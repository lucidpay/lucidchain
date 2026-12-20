package wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

const (
	testAddr  = "cosmos1qyqszqgpqyqszqgpqyqszqgpqyqszqgpjnp7du" // 20 bytes of 0x01
	chainID   = "lucidchain-local-1"
	denom     = "uxlcd"
	proverEnv = "AV_SHIELD_PROVER"
)

func TestBech32(t *testing.T) {
	b, err := AddressBytes(testAddr, "cosmos")
	if err != nil || !bytes.Equal(b, bytes.Repeat([]byte{1}, 20)) {
		t.Fatalf("%x %v", b, err)
	}
	bad := map[string]string{
		"wrong prefix": "other1qyqszqgpqyqszqgpqyqszqgpqyqszqgpjnp7du",
		"bad checksum": testAddr[:len(testAddr)-1] + "q",
		"mixed case":   "Cosmos1qyqszqgpqyqszqgpqyqszqgpqyqszqgpjnp7du",
		"no separator": "cosmosqyqszqgpqyqszqgpqyqszqgpqyqszqgpjnp7du",
		"bad char":     "cosmos1bqszqgpqyqszqgpqyqszqgpqyqszqgpjnp7du",
		"empty":        "",
	}
	for name, s := range bad {
		if _, err := AddressBytes(s, "cosmos"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func hexDigest(d zk.Digest) string {
	b := make([]byte, 32)
	for i, x := range d {
		b[4*i], b[4*i+1], b[4*i+2], b[4*i+3] = byte(x), byte(x>>8), byte(x>>16), byte(x>>24)
	}
	return hex.EncodeToString(b)
}

// eventsFor builds the events the keeper emits for a message (shield_note x2, then shield_transfer).
func eventsFor(t *testing.T, msg json.RawMessage, firstIndex uint64) []Event {
	t.Helper()
	var m struct {
		Nullifiers  []string `json:"nullifiers"`
		CmOut       []string `json:"cm_out"`
		Ciphertexts []string `json:"ciphertexts"`
	}
	if err := json.Unmarshal(msg, &m); err != nil {
		t.Fatal(err)
	}
	hexOfB64 := func(s string) string {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	var evs []Event
	for j := 0; j < 2; j++ {
		evs = append(evs, Event{Type: "shield_note", Attrs: map[string]string{
			"commitment": hexOfB64(m.CmOut[j]), "index": strconv.FormatUint(firstIndex+uint64(j), 10),
			"ciphertext": hexOfB64(m.Ciphertexts[j]), "denom": denom}})
	}
	return append(evs, Event{Type: "shield_transfer", Attrs: map[string]string{
		"nullifier_0": hexOfB64(m.Nullifiers[0]), "nullifier_1": hexOfB64(m.Nullifiers[1])}})
}

// The whole loop with the REAL Rust prover: Go builds the request, the prover proves, Go cross-checks
// nullifiers, commitments and the binding, then a scanner finds the note from chain-shaped events.
func TestDepositWithRealProver(t *testing.T) {
	prover := os.Getenv(proverEnv)
	if prover == "" {
		t.Skip("set " + proverEnv + " to the av-shield-prover binary")
	}
	keys, err := note.DeriveKeys(bytes.Repeat([]byte{5}, note.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	res, err := BuildDeposit(DepositParams{
		ChainID: chainID, AddressPrefix: "cosmos", Denom: denom, AssetID: 1, Submitter: testAddr,
		Amount: 5_000_000, Fee: 10, Anchor: zk.EmptyRoot(), Keys: keys, Memo: []byte("first deposit"),
		ProverPath: prover,
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(res.Message, &m)
	if m["@type"] != "/lucidchain.shield.v1.MsgShieldedTransfer" || m["v_pub_in"] != "5000010" || m["v_pub_out"] != "0" || m["recipient"] != "" {
		t.Fatalf("unexpected message: %v", m)
	}

	assets := map[string]uint32{denom: 1}
	found, err := Scan(keys, chainID, assets, eventsFor(t, res.Message, 0))
	if err != nil || len(found) != 1 {
		t.Fatalf("found %d notes: %v", len(found), err)
	}
	f := found[0]
	if f.Index != 0 || f.Note.Value != 5_000_000 || string(f.Note.Memo) != "first deposit" || f.CM != res.CM {
		t.Fatalf("wrong note: %+v", f)
	}
	// the found note is spendable: it reproduces the commitment from the wallet's own keys
	if zk.NoteCommitment(&keys.PK, f.Note.Value, 1, &f.Note.Rho, &f.Note.Rand) != f.CM {
		t.Fatal("note does not match its commitment")
	}

	// another wallet, another chain id, or an unknown denom finds nothing
	other, _ := note.DeriveKeys(bytes.Repeat([]byte{6}, note.SeedSize))
	evs := eventsFor(t, res.Message, 0)
	if got, _ := Scan(other, chainID, assets, evs); len(got) != 0 {
		t.Fatal("foreign wallet found a note")
	}
	if got, _ := Scan(keys, "other-1", assets, evs); len(got) != 0 {
		t.Fatal("note found under another chain id")
	}
	if got, _ := Scan(keys, chainID, map[string]uint32{}, evs); len(got) != 0 {
		t.Fatal("note found for an unregistered denom")
	}
	// a tampered ciphertext is skipped, not an error
	evs[0].Attrs["ciphertext"] = "00" + evs[0].Attrs["ciphertext"][2:]
	if got, err := Scan(keys, chainID, assets, evs); err != nil || len(got) != 0 {
		t.Fatalf("tampered ciphertext: %d notes, %v", len(got), err)
	}
}

func TestDepositRefusals(t *testing.T) {
	keys, _ := note.DeriveKeys(bytes.Repeat([]byte{5}, note.SeedSize))
	base := DepositParams{ChainID: chainID, AddressPrefix: "cosmos", Denom: denom, AssetID: 1, Submitter: testAddr,
		Amount: 1, Anchor: zk.EmptyRoot(), Keys: keys, ProverPath: "/nonexistent"}
	z := base
	z.Amount = 0
	if _, err := BuildDeposit(z); err == nil {
		t.Fatal("zero amount accepted")
	}
	if _, err := BuildDeposit(base); err == nil {
		t.Fatal("missing prover accepted")
	}
}

func TestParseTxEvents(t *testing.T) {
	raw := `{"tx_response":{"events":[{"type":"shield_note","attributes":[{"key":"index","value":"7"}]}]}}`
	evs, err := ParseTxEvents([]byte(raw))
	if err != nil || len(evs) != 1 || evs[0].Attrs["index"] != "7" {
		t.Fatalf("%v %v", evs, err)
	}
	evs, _ = ParseTxEvents([]byte(`{"events":[{"type":"x","attributes":[]}]}`))
	if len(evs) != 1 {
		t.Fatal("top-level events not read")
	}
}
