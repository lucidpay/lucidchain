package wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// ExpectedVKID is the verifier this wallet builds proofs for (av-shield.stage2.v1). A prover built
// from a different av-shield prints a different id and the deposit is refused.
const ExpectedVKID = "a6f6fb50787503c3412663026ceca4df3e979d64846fc80523ab371fd84a9d81"

type DepositParams struct {
	ChainID       string
	AddressPrefix string // "cosmos" on this chain
	Denom         string
	AssetID       uint32
	Submitter     string    // bech32; signs, pays Amount+Fee, receives Fee back
	Amount        uint64    // value of the new shielded note
	Fee           uint64    // shield fee (paid out of the pool to the submitter): v_pub_in = Amount + Fee
	Anchor        zk.Digest // the chain's current tree root; the empty-tree root for a first deposit
	Keys          *note.Keys
	Memo          []byte
	ProverPath    string
}

// DepositResult: Message is the MsgShieldedTransfer JSON for the tx file; Note must be kept by the wallet.
type DepositResult struct {
	Message json.RawMessage
	Note    note.Note // the received note (index is learned from the chain: see Scan)
	CM      zk.Digest
}

type proverInput struct {
	Real  bool        `json:"real"`
	SK    [8]uint32   `json:"sk"`
	Rho   [8]uint32   `json:"rho"`
	Value uint64      `json:"value"`
	Rand  [10]uint32  `json:"rand"`
	Index uint64      `json:"index"`
	Path  [][8]uint32 `json:"path,omitempty"`
}
type proverOutput struct {
	PK    [8]uint32  `json:"pk"`
	Value uint64     `json:"value"`
	Rand  [10]uint32 `json:"rand"`
}
type proverRequest struct {
	ChainID       string         `json:"chain_id"`
	AddressPrefix string         `json:"address_prefix"`
	Denom         string         `json:"denom"`
	AssetID       uint32         `json:"asset_id"`
	Submitter     string         `json:"submitter"`
	Recipient     string         `json:"recipient,omitempty"`
	Anchor        [8]uint32      `json:"anchor"`
	VPubIn        uint64         `json:"v_pub_in"`
	VPubOut       uint64         `json:"v_pub_out"`
	Fee           uint64         `json:"fee"`
	Inputs        []proverInput  `json:"inputs"`
	Outputs       []proverOutput `json:"outputs"`
	Ciphertexts   []string       `json:"ciphertexts"`
}
type proverResponse struct {
	Message json.RawMessage `json:"message"`
	VKID    string          `json:"vk_id"`
	Binding string          `json:"binding"`
}
type msgView struct {
	Nullifiers []string `json:"nullifiers"`
	CmOut      []string `json:"cm_out"`
	Anchor     string   `json:"anchor"`
}

func digestLE(d zk.Digest) []byte {
	b := make([]byte, 32)
	for i, x := range d {
		binary.LittleEndian.PutUint32(b[4*i:], x)
	}
	return b
}

// BuildDeposit shields `Amount` from the submitter's transparent balance into one note for the wallet's
// own address. Both inputs are dummies (a deposit spends no note) and the second output is a dummy.
// Everything the prover returns is cross-checked against the Go implementation before it is accepted.
func BuildDeposit(p DepositParams) (*DepositResult, error) {
	if p.Amount == 0 || p.Amount > 1<<62 || p.Fee > 1<<62 {
		return nil, errors.New("amount must be in [1, 2^62] and fee at most 2^62")
	}
	var in [zk.NIn]proverInput
	var nf [zk.NIn]zk.Digest
	for i := range in {
		sk, err := note.RandomSecretKey()
		if err != nil {
			return nil, err
		}
		rho, _ := note.RandomDigest()
		rnd, _ := note.RandomNoteRand()
		in[i] = proverInput{Real: false, SK: sk, Rho: rho, Rand: rnd}
		nf[i] = zk.Nullifier(&sk, &rho) // rho of output i
	}
	rand0, _ := note.RandomNoteRand()
	pk1, _ := note.RandomDigest()
	rand1, _ := note.RandomNoteRand()
	outs := []proverOutput{{PK: p.Keys.PK, Value: p.Amount, Rand: rand0}, {PK: pk1, Value: 0, Rand: rand1}}
	var cm [zk.NOut]zk.Digest
	for j, o := range outs {
		cm[j] = zk.NoteCommitment(&o.PK, o.Value, p.AssetID, &nf[j], &o.Rand)
	}

	n := note.Note{Value: p.Amount, Asset: p.AssetID, Rho: nf[0], Rand: rand0, Memo: p.Memo}
	ct0, err := note.Encrypt(p.Keys.Address(), n, p.ChainID, 0, cm[0])
	if err != nil {
		return nil, err
	}
	ct1, err := note.Dummy(p.ChainID, 1, cm[1])
	if err != nil {
		return nil, err
	}

	req := proverRequest{
		ChainID: p.ChainID, AddressPrefix: p.AddressPrefix, Denom: p.Denom, AssetID: p.AssetID,
		Submitter: p.Submitter, Anchor: p.Anchor, VPubIn: p.Amount + p.Fee, Fee: p.Fee,
		Inputs: in[:], Outputs: outs,
		Ciphertexts: []string{base64.StdEncoding.EncodeToString(ct0), base64.StdEncoding.EncodeToString(ct1)},
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(p.ProverPath)
	cmd.Stdin = bytes.NewReader(body) // secrets go through stdin, never argv
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("prover failed: %v: %s", err, stderr.String())
	}
	var resp proverResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("prover output: %w", err)
	}

	// --- cross-checks: Go and Rust must agree on everything the chain will recompute ---
	if resp.VKID != ExpectedVKID {
		return nil, fmt.Errorf("prover vk_id %s, expected %s", resp.VKID, ExpectedVKID)
	}
	var mv msgView
	if err := json.Unmarshal(resp.Message, &mv); err != nil {
		return nil, err
	}
	for i := range nf {
		if mv.Nullifiers[i] != base64.StdEncoding.EncodeToString(digestLE(nf[i])) {
			return nil, fmt.Errorf("nullifier %d differs between Go and the prover", i)
		}
	}
	for j := range cm {
		if mv.CmOut[j] != base64.StdEncoding.EncodeToString(digestLE(cm[j])) {
			return nil, fmt.Errorf("output commitment %d differs between Go and the prover", j)
		}
	}
	sub, err := AddressBytes(p.Submitter, p.AddressPrefix)
	if err != nil {
		return nil, err
	}
	vk, _ := hex.DecodeString(ExpectedVKID)
	var vk32 [32]byte
	copy(vk32[:], vk)
	b := zk.ComputeBinding(zk.BindingFields{
		ChainID: p.ChainID, VKID: vk32, Denom: p.Denom, Submitter: sub, Ciphertexts: [][]byte{ct0, ct1},
	})
	if hex.EncodeToString(b[:]) != resp.Binding {
		return nil, errors.New("binding differs between Go and the prover")
	}
	return &DepositResult{Message: resp.Message, Note: n, CM: cm[0]}, nil
}
