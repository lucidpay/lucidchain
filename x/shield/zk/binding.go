package zk

import (
	"crypto/sha256"
	"encoding/binary"
)

// BindingDomain separates shield bindings from every other hash in the system.
const BindingDomain = "lucidchain/shield/v1/binding"

// BindingFields is everything a shielded transaction must be tied to that is NOT already a public
// value of the statement. The proof is bound to the hash of these (p3-uni-stark absorbs the public
// values, including the binding limbs, into the Fiat-Shamir transcript), so changing any field
// invalidates the proof: a relayer or mempool observer cannot redirect an unshield, swap the note
// ciphertexts, or replay the proof on another chain or verifier.
type BindingFields struct {
	ChainID     string
	VKID        [32]byte // the verifier this proof is for
	Denom       string   // the asset's bank denom (asset id is public, the denom mapping can change)
	Submitter   []byte   // signer: pays v_pub_in and receives the fee
	Recipient   []byte   // receives v_pub_out; empty if v_pub_out == 0
	Ciphertexts [][]byte // note payloads, in output order
}

func lp(h interface{ Write([]byte) (int, error) }, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	h.Write(n[:])
	h.Write(b)
}

// ComputeBinding is SHA-256 over the domain tag and the length-prefixed fields.
func ComputeBinding(f BindingFields) [32]byte {
	h := sha256.New()
	lp(h, []byte(BindingDomain))
	lp(h, []byte(f.ChainID))
	lp(h, f.VKID[:])
	lp(h, []byte(f.Denom))
	lp(h, f.Submitter)
	lp(h, f.Recipient)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(f.Ciphertexts)))
	h.Write(n[:])
	for _, c := range f.Ciphertexts {
		lp(h, c)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// BindingToLimbs splits a 32-byte binding exactly as the Rust prover CLI's limbs_from_binding and
// the Go zone adapter's bindingToLimbs do: the bytes are one big-endian 256-bit integer, limb i is
// bits [16i, 16i+16), least significant limb first.
func BindingToLimbs(d [32]byte) (out [BindingLimbs]uint32) {
	for i := range out {
		out[i] = uint32(d[30-2*i])<<8 | uint32(d[31-2*i])
	}
	return
}
