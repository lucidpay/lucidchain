package wallet

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// SpendParams is what Transfer and Consolidate share. Nothing public moves but Fee,
// which the pool pays to the Submitter.
type SpendParams struct {
	ChainID, AddressPrefix, Denom string
	AssetID                       uint32
	Submitter                     string
	Fee                           uint64
	Anchor                        zk.Digest
	Keys                          *note.Keys
	History                       *History
	ProverPath                    string
}

// Disclosure opens the payee's note to a verifier without a viewing key. The payee
// also needs it: a payer could send a ciphertext that does not decrypt. It reveals
// the amount, so send it only to the merchant and facilitator.
type Disclosure struct {
	Output int         `json:"output"`
	Value  uint64      `json:"value,string"`
	Rand   zk.NoteRand `json:"rand"`
}

type TransferResult struct {
	Message    json.RawMessage
	Disclosure Disclosure // of the payee's note
	Change     uint64
}

func (p SpendParams) spend(picked []Found, outs [zk.NOut]output) (*spent, error) {
	return buildSpend(spend{ChainID: p.ChainID, AddressPrefix: p.AddressPrefix, Denom: p.Denom, AssetID: p.AssetID,
		Submitter: p.Submitter, Fee: p.Fee, Anchor: p.Anchor, Keys: p.Keys, History: p.History,
		ProverPath: p.ProverPath, picked: picked, outputs: outs})
}

// BuildTransfer pays amount to a shielded address. Output 0 is the payee's note and
// output 1 the change.
func BuildTransfer(p SpendParams, to note.Address, amount uint64, memo []byte) (*TransferResult, error) {
	if amount == 0 || amount > maxAmount || p.Fee > maxAmount {
		return nil, errors.New("amount must be in [1, 2^62] and fee at most 2^62")
	}
	picked, total, err := selectNotes(p.History.Unspent(p.Keys, p.Denom), amount+p.Fee)
	if err != nil {
		return nil, err
	}
	change := total - amount - p.Fee
	outs := [zk.NOut]output{{to: &to, value: amount, memo: memo}}
	if change > 0 {
		self := p.Keys.Address()
		outs[1] = output{to: &self, value: change}
	}
	res, err := p.spend(picked, outs)
	if err != nil {
		return nil, err
	}
	return &TransferResult{Message: res.message, Change: change,
		Disclosure: Disclosure{Output: 0, Value: amount, Rand: res.rands[0]}}, nil
}

// BuildConsolidate merges this wallet's two smallest notes into one.
func BuildConsolidate(p SpendParams) (json.RawMessage, uint64, error) {
	notes := p.History.Unspent(p.Keys, p.Denom)
	if len(notes) < 2 {
		return nil, 0, errors.New("nothing to consolidate: fewer than two notes")
	}
	slices.SortFunc(notes, func(a, b Found) int {
		if a.Note.Value < b.Note.Value || (a.Note.Value == b.Note.Value && a.Index < b.Index) {
			return -1
		}
		return 1
	})
	total := notes[0].Note.Value + notes[1].Note.Value
	if p.Fee >= total {
		return nil, 0, errors.New("fee is not smaller than the two notes")
	}
	self := p.Keys.Address()
	res, err := p.spend(notes[:2], [zk.NOut]output{{to: &self, value: total - p.Fee}})
	if err != nil {
		return nil, 0, err
	}
	return res.message, total - p.Fee, nil
}
