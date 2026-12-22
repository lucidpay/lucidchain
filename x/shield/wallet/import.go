package wallet

import (
	"errors"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// ErrNoSuchNote: no transaction in the history created the disclosed note.
var ErrNoSuchNote = errors.New("wallet: disclosed note is not in the history")

type transfer struct {
	nullifiers [zk.NIn]zk.Digest
	indexes    []uint64 // leaf of each output, in output order
}

// Import adds a note from a payer's disclosure, for when its ciphertext does not
// decrypt. It is accepted only if it opens a commitment to this wallet's key.
func (h *History) Import(d Disclosure, keys *note.Keys, denom string, asset uint32) error {
	if d.Output < 0 || d.Output >= zk.NOut || !zk.IsCanonical(d.Rand[:]) {
		return ErrNoSuchNote
	}
	for _, t := range h.transfers {
		if d.Output >= len(t.indexes) {
			continue
		}
		i := t.indexes[d.Output]
		rho := t.nullifiers[d.Output]
		cm := zk.NoteCommitment(&keys.PK, d.Value, asset, &rho, &d.Rand)
		if h.leaves[i] != cm {
			continue
		}
		if _, ok := h.found[i]; !ok {
			h.found[i] = Found{Index: i, CM: cm, Denom: denom,
				Note: note.Note{Value: d.Value, Asset: asset, Rho: rho, Rand: d.Rand}}
		}
		return nil
	}
	return ErrNoSuchNote
}
