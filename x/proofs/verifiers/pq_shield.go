package verifiers

// Hash-based verifier for x/shield's shielded-pool statement (Rust crate av-shield, guest
// pq-shield-guest). It is independent of the zone verifier in pq.go: its own wasm image and pin,
// its own vk_id, its own 69-value statement. It never touches x/proofs checkpoints or registry.
//
// Go validates the statement completely (zk.ParseStatement) before the guest is called, so a bad
// transaction is a cheap deterministic rejection and never reaches the transport. Every error that
// wraps types.ErrVerifierFault is an infrastructure failure and must halt the node.

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/lucidpay/lucidchain/x/proofs/types"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

//go:embed wasm/embed/pq_shield_verifier.wasm
var pqShieldWasm []byte

//go:embed wasm/embed/selfcheck_shield_transfer_proof.bin
var shieldSelfCheckTransferProof []byte

//go:embed wasm/embed/selfcheck_shield_transfer_pub.bin
var shieldSelfCheckTransferPub []byte

//go:embed wasm/embed/selfcheck_shield_unshield_proof.bin
var shieldSelfCheckUnshieldProof []byte

//go:embed wasm/embed/selfcheck_shield_unshield_pub.bin
var shieldSelfCheckUnshieldPub []byte

const (
	// pqShieldWasmPinnedHex is sha256(pq_shield_verifier.wasm) of the canonical build
	// (rust_reference/BUILD_SHIELD.md: PQ_VERIFY=1 scripts/build_wasm_shield.sh). Change it only in
	// the same commit that replaces the embedded image AND the selfcheck_shield_*.bin files.
	pqShieldWasmPinnedHex = "d11ad00e75b94570ed47136a55765de184d60252c6ee2ba52a3ad45a0de1ad6a"
	// pqShieldVKIDHex is the golden vk_id of av-shield.stage2.v1 (av-shield/tests/vk_id.rs).
	pqShieldVKIDHex = "a6f6fb50787503c3412663026ceca4df3e979d64846fc80523ab371fd84a9d81"

	// ShieldNumPublicValues is the statement's public-value count: 16 binding limbs, asset, anchor (8),
	// 2 nullifiers (16), 2 output commitments (16), v_pub_in, v_pub_out and fee (4 limbs each).
	ShieldNumPublicValues         = 69
	shieldWireMaxPublicInputBytes = 4 + 4*ShieldNumPublicValues
)

// Compile-time: the Go statement layout and this adapter agree on the count.
const (
	_ = uint(ShieldNumPublicValues - zk.NumPublicVals)
	_ = uint(zk.NumPublicVals - ShieldNumPublicValues)
)

var (
	// PQShieldWasmPinnedImage is the decoded pin. A var only so tests can simulate a mismatch.
	PQShieldWasmPinnedImage = mustHex32(pqShieldWasmPinnedHex)
	// PQShieldVKID is the only vk_id the shield guest accepts.
	PQShieldVKID = mustHex32(pqShieldVKIDHex)

	// ErrShieldInvalid and ErrShieldMalformed are deterministic rejections of a well-formed request.
	ErrShieldInvalid   = errors.New("shield proof is invalid")
	ErrShieldMalformed = errors.New("shield proof is malformed")
)

// ShieldWasmImageHash is sha256 of the embedded shield guest.
func ShieldWasmImageHash() [32]byte { return sha256.Sum256(pqShieldWasm) }

// ShieldPQ verifies shielded-transaction proofs. It satisfies x/shield/types.Verifier.
type ShieldPQ struct {
	transport     PQTransport
	vkID          [VKIDLen]byte
	maxProofBytes int
}

// NewShieldPQ wraps a transport that runs the shield guest. maxProofBytes is checked before the
// transport is touched, so the guest cannot be used as a DoS amplifier.
func NewShieldPQ(transport PQTransport, maxProofBytes int) *ShieldPQ {
	if maxProofBytes < 1 || maxProofBytes > PQWireMaxProofBytes {
		panic(fmt.Sprintf("verifiers: shield maxProofBytes %d outside [1, %d]", maxProofBytes, PQWireMaxProofBytes))
	}
	return &ShieldPQ{transport: transport, vkID: PQShieldVKID, maxProofBytes: maxProofBytes}
}

// VKID returns the verifier identity this guest accepts. x/shield puts it in the proof binding.
func (v *ShieldPQ) VKID() [VKIDLen]byte { return v.vkID }

// Verify checks a proof against the 69 public values. The values must already be exactly what the
// chain derived from the message and state (binding included); nothing here trusts the submitter.
func (v *ShieldPQ) Verify(values []uint32, proof []byte) error {
	if len(values) != ShieldNumPublicValues {
		return fmt.Errorf("shield: %d public values, want %d", len(values), ShieldNumPublicValues)
	}
	if _, err := zk.ParseStatement(values); err != nil {
		return err
	}
	if len(proof) == 0 {
		return errors.New("shield: empty proof")
	}
	if len(proof) > v.maxProofBytes {
		return fmt.Errorf("shield: proof is %d bytes, limit is %d", len(proof), v.maxProofBytes)
	}
	resp, err := v.transport.Verify(PQRequest{VKID: v.vkID, PublicInputs: zk.EncodePublicInputs(values), Proof: proof})
	if err != nil {
		if errors.Is(err, ErrGuestTrap) {
			return fmt.Errorf("%w: %v", ErrShieldMalformed, err)
		}
		return fmt.Errorf("%w: %v", types.ErrVerifierFault, err)
	}
	switch resp.Status {
	case StatusValid:
		return nil
	case StatusInvalid:
		return ErrShieldInvalid
	case StatusMalformed:
		return ErrShieldMalformed
	default:
		return fmt.Errorf("%w: unknown verdict status %d", types.ErrVerifierFault, resp.Status)
	}
}

// ShieldKnownAnswers returns the embedded shield proofs (a private transfer and an unshield).
func ShieldKnownAnswers() []PQKnownAnswer {
	return []PQKnownAnswer{
		{VKID: PQShieldVKID, Pub: shieldSelfCheckTransferPub, Proof: shieldSelfCheckTransferProof},
		{VKID: PQShieldVKID, Pub: shieldSelfCheckUnshieldPub, Proof: shieldSelfCheckUnshieldProof},
	}
}

func pubAt(idx int) int { return 4 + 4*idx }

func mutateWord(pub []byte, idx int, f func(uint32) uint32) []byte {
	m := bytes.Clone(pub)
	binary.LittleEndian.PutUint32(m[pubAt(idx):], f(binary.LittleEndian.Uint32(m[pubAt(idx):])))
	return m
}

// ShieldSelfCheck runs each known answer through the transport and requires:
//   - the genuine proof is VALID, and a flipped proof byte is not VALID;
//   - well-formed but wrong statements (asset, anchor, binding changed) are INVALID;
//   - statements that break a rule the AIR relies on are MALFORMED: a duplicate nullifier (the same
//     note spent twice in one transaction), a duplicate output commitment, both transparent flows
//     set, an out-of-range amount limb and a non-canonical element.
//
// The probes go straight to the guest (not through ShieldPQ.Verify), so they test the guest's own
// rules, not Go's. Any failure means a bad deployment and the node must not start.
func ShieldSelfCheck(tr PQTransport, answers []PQKnownAnswer) error {
	if len(answers) == 0 {
		return errors.New("shield self-check needs at least one known answer")
	}
	type probe struct {
		name string
		pub  func([]byte) []byte
		want Status
	}
	copyWords := func(pub []byte, dst, src int) []byte {
		m := bytes.Clone(pub)
		copy(m[pubAt(dst):pubAt(dst)+4*zk.DigestElems], pub[pubAt(src):pubAt(src)+4*zk.DigestElems])
		return m
	}
	probes := []probe{
		{"asset + 1", func(p []byte) []byte { return mutateWord(p, zk.PVAsset, func(x uint32) uint32 { return x + 1 }) }, StatusInvalid},
		{"anchor changed", func(p []byte) []byte { return mutateWord(p, zk.PVAnchor, func(x uint32) uint32 { return x ^ 1 }) }, StatusInvalid},
		{"binding changed", func(p []byte) []byte { return mutateWord(p, zk.PVBinding, func(x uint32) uint32 { return x ^ 1 }) }, StatusInvalid},
		{"duplicate nullifier", func(p []byte) []byte { return copyWords(p, zk.PVNF+zk.DigestElems, zk.PVNF) }, StatusMalformed},
		{"duplicate commitment", func(p []byte) []byte { return copyWords(p, zk.PVCmOut+zk.DigestElems, zk.PVCmOut) }, StatusMalformed},
		{"both public flows", func(p []byte) []byte {
			m := mutateWord(p, zk.PVVIn, func(uint32) uint32 { return 1 })
			return mutateWord(m, zk.PVVOut, func(uint32) uint32 { return 1 })
		}, StatusMalformed},
		{"fee limb >= 2^16", func(p []byte) []byte {
			return mutateWord(p, zk.PVFee+zk.AmountLimbs-1, func(uint32) uint32 { return 1 << 16 })
		}, StatusMalformed},
		{"non-canonical element", func(p []byte) []byte { return mutateWord(p, zk.PVAsset, func(uint32) uint32 { return zk.Modulus }) }, StatusMalformed},
	}
	for _, ka := range answers {
		id := ka.VKID[:4]
		if len(ka.Pub) != shieldWireMaxPublicInputBytes {
			return fmt.Errorf("shield self-check vk_id %x: embedded public inputs are %d bytes, want %d", id, len(ka.Pub), shieldWireMaxPublicInputBytes)
		}
		run := func(pub, proof []byte) (Status, error) {
			resp, err := tr.Verify(PQRequest{VKID: ka.VKID, PublicInputs: pub, Proof: proof})
			return resp.Status, err
		}
		st, err := run(ka.Pub, ka.Proof)
		if err != nil {
			return fmt.Errorf("shield self-check vk_id %x: %w", id, err)
		}
		if st != StatusValid {
			return fmt.Errorf("shield self-check vk_id %x: known-good proof got status %d", id, st)
		}
		flipped := bytes.Clone(ka.Proof)
		flipped[len(flipped)/2] ^= 0x01
		if st, err = run(ka.Pub, flipped); err != nil {
			return fmt.Errorf("shield self-check vk_id %x (flipped proof): %w", id, err)
		}
		if st == StatusValid {
			return fmt.Errorf("shield self-check vk_id %x: tampered proof verified", id)
		}
		for _, p := range probes {
			st, err := run(p.pub(ka.Pub), ka.Proof)
			if err != nil {
				return fmt.Errorf("shield self-check vk_id %x (%s): %w", id, p.name, err)
			}
			if st != p.want {
				return fmt.Errorf("shield self-check vk_id %x: %s got status %d, want %d", id, p.name, st, p.want)
			}
		}
	}
	return nil
}

// ShieldPQConfig configures the in-process shield verifier.
type ShieldPQConfig struct {
	// MaxInstances bounds concurrent guest instances. Messages execute one at a time in
	// FinalizeBlock, so consensus needs 1; 2-4 covers simulation and RPC.
	MaxInstances int
	// Timeout bounds one execution. A timeout is a fault and halts the node: keep it a large
	// multiple of the slowest validator's worst-case verify time.
	Timeout     time.Duration
	MemoryPages uint32 // 64 KiB each
}

// DefaultShieldPQ builds the shield verifier and a close func to run at shutdown. It refuses to
// return anything if the embedded guest is not the pinned build, has the wrong import/export
// shape, or if a known answer does not behave as expected. It builds no gnark verifiers.
func DefaultShieldPQ(ctx context.Context, cfg ShieldPQConfig) (*ShieldPQ, func() error, error) {
	tr, err := newWasmTransportFor(ctx, pqShieldWasm, PQShieldWasmPinnedImage, shieldWireMaxPublicInputBytes,
		cfg.MaxInstances, cfg.Timeout, cfg.MemoryPages)
	if err != nil {
		return nil, nil, fmt.Errorf("shield pq: %w", err)
	}
	if err := ShieldSelfCheck(tr, ShieldKnownAnswers()); err != nil {
		_ = tr.Close()
		return nil, nil, err
	}
	return NewShieldPQ(tr, PQWireMaxProofBytes), tr.Close, nil
}
