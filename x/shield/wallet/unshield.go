package wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

const maxAmount = 1 << 62

type UnshieldParams struct {
	ChainID, AddressPrefix, Denom string
	AssetID                       uint32
	Submitter                     string // bech32; signs the tx and receives Fee
	Recipient                     string // bech32; receives Amount
	Amount, Fee                   uint64
	Anchor                        zk.Digest // the chain's current tree root
	Keys                          *note.Keys
	History                       *History
	ProverPath                    string
}

type UnshieldResult struct {
	Message json.RawMessage
	Change  uint64
}

// selectNotes picks one note, or else two, covering need. The smallest sufficient choice wins.
func selectNotes(notes []Found, need uint64) ([]Found, uint64, error) {
	notes = slices.Clone(notes)
	slices.SortFunc(notes, func(a, b Found) int {
		if a.Note.Value != b.Note.Value {
			if a.Note.Value < b.Note.Value {
				return -1
			}
			return 1
		}
		return int(a.Index) - int(b.Index)
	})
	for _, n := range notes {
		if n.Note.Value >= need {
			return []Found{n}, n.Note.Value, nil
		}
	}
	var best []Found
	var bestSum uint64
	for i := range notes {
		for k := i + 1; k < len(notes); k++ {
			sum := notes[i].Note.Value + notes[k].Note.Value
			if sum >= need && (best == nil || sum < bestSum) {
				best, bestSum = []Found{notes[i], notes[k]}, sum
			}
		}
	}
	if best == nil {
		return nil, 0, fmt.Errorf("no one or two notes cover %d: not enough funds, or notes need consolidating", need)
	}
	return best, bestSum, nil
}

// BuildUnshield pays Amount from shielded notes to a transparent Recipient; change stays shielded.
func BuildUnshield(p UnshieldParams) (*UnshieldResult, error) {
	if p.Amount == 0 || p.Amount > maxAmount || p.Fee > maxAmount {
		return nil, errors.New("amount must be in [1, 2^62] and fee at most 2^62")
	}
	rcpt, err := AddressBytes(p.Recipient, p.AddressPrefix)
	if err != nil {
		return nil, fmt.Errorf("recipient: %w", err)
	}
	picked, total, err := selectNotes(p.History.Unspent(p.Keys, p.Denom), p.Amount+p.Fee)
	if err != nil {
		return nil, err
	}
	change := total - p.Amount - p.Fee
	self := p.Keys.Address()
	var want [zk.NOut]output
	if change > 0 {
		want[0] = output{to: &self, value: change}
	}
	res, err := buildSpend(spend{ChainID: p.ChainID, AddressPrefix: p.AddressPrefix, Denom: p.Denom, AssetID: p.AssetID,
		Submitter: p.Submitter, Recipient: p.Recipient, rcpt: rcpt, VPubOut: p.Amount, Fee: p.Fee, Anchor: p.Anchor,
		Keys: p.Keys, History: p.History, ProverPath: p.ProverPath, picked: picked, outputs: want})
	if err != nil {
		return nil, err
	}
	return &UnshieldResult{Message: res.message, Change: change}, nil
}

// output is one note to create. A nil address makes a dummy.
type output struct {
	to    *note.Address
	value uint64
	memo  []byte
}

type spend struct {
	ChainID, AddressPrefix, Denom string
	AssetID                       uint32
	Submitter, Recipient          string
	rcpt                          []byte
	VPubOut, Fee                  uint64
	Anchor                        zk.Digest
	Keys                          *note.Keys
	History                       *History
	ProverPath                    string
	picked                        []Found
	outputs                       [zk.NOut]output
}

type spent struct {
	message json.RawMessage
	rands   [zk.NOut]zk.NoteRand
}

// buildSpend proves a spend of the picked notes and checks the prover's answer.
func buildSpend(p spend) (*spent, error) {
	sub, err := AddressBytes(p.Submitter, p.AddressPrefix)
	if err != nil {
		return nil, fmt.Errorf("submitter: %w", err)
	}
	picked, rcpt := p.picked, p.rcpt
	var in [zk.NIn]proverInput
	var nf [zk.NIn]zk.Digest
	for i := range in {
		if i < len(picked) {
			n := picked[i]
			path, root, err := p.History.Path(n.Index)
			if err != nil {
				return nil, err
			}
			if root != p.Anchor {
				return nil, errors.New("rebuilt root differs from the chain's root: history is incomplete or stale")
			}
			sib := make([][8]uint32, len(path))
			copy(sib, path)
			in[i] = proverInput{Real: true, SK: p.Keys.SK, Rho: n.Note.Rho, Value: n.Note.Value,
				Rand: n.Note.Rand, Index: n.Index, Path: sib}
		} else {
			sk, err := note.RandomSecretKey()
			if err != nil {
				return nil, err
			}
			rho, err := note.RandomDigest()
			if err != nil {
				return nil, err
			}
			rnd, err := note.RandomNoteRand()
			if err != nil {
				return nil, err
			}
			in[i] = proverInput{SK: sk, Rho: rho, Rand: rnd}
		}
		nf[i] = zk.Nullifier(&in[i].SK, &in[i].Rho)
	}

	outs := make([]proverOutput, zk.NOut)
	var cm [zk.NOut]zk.Digest
	var rands [zk.NOut]zk.NoteRand
	cts := make([][]byte, zk.NOut)
	for j, o := range p.outputs {
		if rands[j], err = note.RandomNoteRand(); err != nil {
			return nil, err
		}
		outs[j].Rand, outs[j].Value = rands[j], o.value
		if o.to != nil {
			outs[j].PK = o.to.PK
		} else if outs[j].PK, err = note.RandomDigest(); err != nil {
			return nil, err
		}
		pk := zk.Digest(outs[j].PK)
		cm[j] = zk.NoteCommitment(&pk, o.value, p.AssetID, &nf[j], &rands[j])
		if o.to != nil {
			n := note.Note{Value: o.value, Asset: p.AssetID, Rho: nf[j], Rand: rands[j], Memo: o.memo}
			cts[j], err = note.Encrypt(*o.to, n, p.ChainID, j, cm[j])
		} else {
			cts[j], err = note.Dummy(p.ChainID, j, cm[j])
		}
		if err != nil {
			return nil, err
		}
	}

	b64 := base64.StdEncoding.EncodeToString
	req := proverRequest{
		ChainID: p.ChainID, AddressPrefix: p.AddressPrefix, Denom: p.Denom, AssetID: p.AssetID,
		Submitter: p.Submitter, Recipient: p.Recipient, Anchor: p.Anchor,
		VPubOut: p.VPubOut, Fee: p.Fee, Inputs: in[:], Outputs: outs,
		Ciphertexts: []string{b64(cts[0]), b64(cts[1])},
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

	// Check every field before anyone signs it.
	if resp.VKID != ExpectedVKID {
		return nil, fmt.Errorf("prover vk_id %s, expected %s", resp.VKID, ExpectedVKID)
	}
	var m struct {
		Type        string   `json:"@type"`
		Submitter   string   `json:"submitter"`
		Denom       string   `json:"denom"`
		Recipient   string   `json:"recipient"`
		Anchor      string   `json:"anchor"`
		Nullifiers  []string `json:"nullifiers"`
		CmOut       []string `json:"cm_out"`
		VPubIn      string   `json:"v_pub_in"`
		VPubOut     string   `json:"v_pub_out"`
		Fee         string   `json:"fee"`
		Ciphertexts []string `json:"ciphertexts"`
	}
	if err := json.Unmarshal(resp.Message, &m); err != nil {
		return nil, err
	}
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	if m.Type != "/lucidchain.shield.v1.MsgShieldedTransfer" ||
		m.Submitter != p.Submitter || m.Recipient != p.Recipient || m.Denom != p.Denom ||
		m.VPubIn != "0" || m.VPubOut != u(p.VPubOut) || m.Fee != u(p.Fee) ||
		m.Anchor != b64(digestLE(p.Anchor)) ||
		!slices.Equal(m.Nullifiers, []string{b64(digestLE(nf[0])), b64(digestLE(nf[1]))}) ||
		!slices.Equal(m.CmOut, []string{b64(digestLE(cm[0])), b64(digestLE(cm[1]))}) ||
		!slices.Equal(m.Ciphertexts, req.Ciphertexts) {
		return nil, errors.New("prover returned a message that differs from what was requested")
	}
	vk, err := hex.DecodeString(ExpectedVKID)
	if err != nil {
		return nil, err
	}
	bind := zk.ComputeBinding(zk.BindingFields{ChainID: p.ChainID, VKID: [32]byte(vk), Denom: p.Denom,
		Submitter: sub, Recipient: rcpt, Ciphertexts: cts})
	if hex.EncodeToString(bind[:]) != resp.Binding {
		return nil, errors.New("binding differs between Go and the prover")
	}
	return &spent{message: resp.Message, rands: rands}, nil
}
