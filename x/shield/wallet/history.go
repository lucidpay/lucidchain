package wallet

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// History is the wallet's view of the pool, rebuilt from every shielded transaction.
type History struct {
	leaves map[uint64]zk.Digest
	spent  map[zk.Digest]bool
	found  map[uint64]Found

	transfers []transfer
}

func NewHistory() *History {
	return &History{leaves: map[uint64]zk.Digest{}, spent: map[zk.Digest]bool{}, found: map[uint64]Found{}}
}

// Add reads `q tx <hash> -o json`, or a page of `q txs ... -o json`. Order and repeats do not matter.
func (h *History) Add(raw []byte, keys *note.Keys, chainID string, assets map[string]uint32) error {
	var page struct {
		Txs         []json.RawMessage `json:"txs"`
		TxResponses []json.RawMessage `json:"tx_responses"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return err
	}
	txs := page.TxResponses
	if len(txs) == 0 {
		txs = page.Txs
	}
	if len(txs) == 0 {
		txs = []json.RawMessage{raw}
	}
	for _, tx := range txs {
		evs, err := ParseTxEvents(tx)
		if err != nil {
			return err
		}
		if err := h.addEvents(evs, keys, chainID, assets); err != nil {
			return err
		}
	}
	return nil
}

// addEvents records one transaction.
func (h *History) addEvents(evs []Event, keys *note.Keys, chainID string, assets map[string]uint32) error {
	var indexes []uint64
	for _, e := range evs {
		switch e.Type {
		case "shield_note":
			cm, err := digestFromHex(e.Attrs["commitment"])
			if err != nil {
				return err
			}
			i, err := strconv.ParseUint(e.Attrs["index"], 10, 64)
			if err != nil {
				return err
			}
			if old, ok := h.leaves[i]; ok && old != cm {
				return fmt.Errorf("two different commitments at leaf %d: mixed chains?", i)
			}
			h.leaves[i] = cm
			indexes = append(indexes, i)
		case "shield_transfer":
			t := transfer{indexes: indexes}
			indexes = nil
			for n, k := range []string{"nullifier_0", "nullifier_1"} {
				nf, err := digestFromHex(e.Attrs[k])
				if err != nil {
					return err
				}
				h.spent[nf] = true
				t.nullifiers[n] = nf
			}
			h.transfers = append(h.transfers, t)
		}
	}
	found, err := Scan(keys, chainID, assets, evs)
	if err != nil {
		return err
	}
	for _, f := range found {
		h.found[f.Index] = f
	}
	return nil
}

// Unspent lists this wallet's spendable notes of one denom.
func (h *History) Unspent(keys *note.Keys, denom string) []Found {
	var out []Found
	for _, f := range h.found {
		nf := zk.Nullifier(&keys.SK, &f.Note.Rho)
		if f.Denom == denom && f.Note.Value > 0 && !h.spent[nf] {
			out = append(out, f)
		}
	}
	return out
}

// Path returns the sibling path of a leaf (level 0 first) and the current tree root.
// It fails if any leaf is missing, because the root would be wrong.
func (h *History) Path(index uint64) ([]zk.Digest, zk.Digest, error) {
	level := make([]zk.Digest, len(h.leaves))
	for i := range level {
		cm, ok := h.leaves[uint64(i)]
		if !ok {
			return nil, zk.Digest{}, fmt.Errorf("history is incomplete: leaf %d is missing", i)
		}
		level[i] = cm
	}
	if index >= uint64(len(level)) {
		return nil, zk.Digest{}, errors.New("leaf index outside the tree")
	}
	zeros := zk.ZeroHashes()
	path := make([]zk.Digest, zk.TreeDepth)
	pos := index
	for d := 0; d < zk.TreeDepth; d++ {
		if len(level)%2 == 1 {
			level = append(level, zeros[d])
		}
		path[d] = level[pos^1]
		next := make([]zk.Digest, len(level)/2)
		for i := range next {
			next[i] = zk.Compress(&level[2*i], &level[2*i+1])
		}
		level, pos = next, pos/2
	}
	return path, level[0], nil
}
