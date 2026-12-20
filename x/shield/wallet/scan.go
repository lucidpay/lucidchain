package wallet

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// Event is one chain event with its attributes by key.
type Event struct {
	Type  string
	Attrs map[string]string
}

// ParseTxEvents reads the events of `lucidchaind q tx <hash> -o json` (top level or under tx_response).
func ParseTxEvents(raw []byte) ([]Event, error) {
	type attr struct{ Key, Value string }
	type ev struct {
		Type       string
		Attributes []attr
	}
	var top struct {
		Events     []ev
		TxResponse *struct{ Events []ev } `json:"tx_response"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, err
	}
	src := top.Events
	if len(src) == 0 && top.TxResponse != nil {
		src = top.TxResponse.Events
	}
	out := make([]Event, 0, len(src))
	for _, e := range src {
		m := map[string]string{}
		for _, a := range e.Attributes {
			m[a.Key] = a.Value
		}
		out = append(out, Event{Type: e.Type, Attrs: m})
	}
	return out, nil
}

// Found is a note this wallet can spend. Index is its leaf position in the tree.
type Found struct {
	Index uint64
	CM    zk.Digest
	Denom string
	Note  note.Note
}

func digestFromHex(s string) (d zk.Digest, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return d, errors.New("bad digest hex")
	}
	for i := range d {
		d[i] = uint32(b[4*i]) | uint32(b[4*i+1])<<8 | uint32(b[4*i+2])<<16 | uint32(b[4*i+3])<<24
	}
	return d, nil
}

// Scan finds the notes in `events` that belong to keys. The handler emits the two shield_note events
// of a transfer BEFORE its shield_transfer event, and output j's rho is nullifier j, so notes are
// buffered until the transfer that follows them. Anything that is not a valid note for this wallet
// (foreign, corrupt, or inconsistent with its commitment) is silently skipped. assets maps denom to
// the asset id the chain registered.
func Scan(keys *note.Keys, chainID string, assets map[string]uint32, events []Event) ([]Found, error) {
	type pending struct {
		cm    zk.Digest
		index uint64
		ct    []byte
		denom string
	}
	var buf []pending
	var found []Found
	for _, e := range events {
		switch e.Type {
		case "shield_note":
			cm, err := digestFromHex(e.Attrs["commitment"])
			if err != nil {
				return nil, err
			}
			idx, err := strconv.ParseUint(e.Attrs["index"], 10, 64)
			if err != nil {
				return nil, err
			}
			ct, err := hex.DecodeString(e.Attrs["ciphertext"])
			if err != nil {
				return nil, err
			}
			buf = append(buf, pending{cm, idx, ct, e.Attrs["denom"]})
		case "shield_transfer":
			var nfs [zk.NIn]zk.Digest
			var err error
			if nfs[0], err = digestFromHex(e.Attrs["nullifier_0"]); err != nil {
				return nil, err
			}
			if nfs[1], err = digestFromHex(e.Attrs["nullifier_1"]); err != nil {
				return nil, err
			}
			for j, p := range buf {
				asset, ok := assets[p.denom]
				if !ok || j >= zk.NOut {
					continue
				}
				if n, err := keys.Decrypt(p.ct, chainID, j, p.cm, nfs[j], asset); err == nil {
					found = append(found, Found{Index: p.index, CM: p.cm, Denom: p.denom, Note: *n})
				}
			}
			buf = nil
		}
	}
	return found, nil
}
