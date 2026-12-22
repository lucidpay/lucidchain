package wallet

import (
	"os"
	"testing"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// Set AV_SHIELD_PROVER to run these with real proofs; otherwise the fake prover answers.
func spendFixture(t *testing.T, values ...uint64) SpendParams {
	t.Helper()
	keys, err := note.DeriveKeys(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	h := NewHistory()
	for i, v := range values {
		rho, _ := note.RandomDigest()
		rnd, _ := note.RandomNoteRand()
		cm := zk.NoteCommitment(&keys.PK, v, 1, &rho, &rnd)
		h.leaves[uint64(i)] = cm
		h.found[uint64(i)] = Found{Index: uint64(i), CM: cm, Denom: "uxlcd", Note: note.Note{Value: v, Asset: 1, Rho: rho, Rand: rnd}}
	}
	_, root, err := h.Path(0)
	if err != nil {
		t.Fatal(err)
	}
	prover := os.Getenv("AV_SHIELD_PROVER")
	if prover == "" {
		prover = os.Args[0]
		t.Setenv("FAKE_PROVER", "honest")
	}
	return SpendParams{ChainID: "c", AddressPrefix: "cosmos", Denom: "uxlcd", AssetID: 1,
		Submitter: fakeAddr(1), Anchor: root, Keys: keys, History: h, ProverPath: prover}
}

func TestTransferReachesPayeeAndReturnsChange(t *testing.T) {
	p := spendFixture(t, 700, 600)
	payee, _ := note.DeriveKeys([]byte("merchant-seed-merchant-seed-0000")[:32])
	res, err := BuildTransfer(p, payee.Address(), 1000, []byte("x402:abc"))
	if err != nil || res.Change != 300 {
		t.Fatalf("%v %+v", err, res)
	}
	assets := map[string]uint32{"uxlcd": 1}
	evs := eventsFor(t, res.Message, 2)
	got, err := Scan(payee, "c", assets, evs)
	if err != nil || len(got) != 1 || got[0].Note.Value != 1000 || got[0].Index != 2 || string(got[0].Note.Memo) != "x402:abc" {
		t.Fatalf("payee scan: %v %+v", err, got)
	}
	mine, err := Scan(p.Keys, "c", assets, evs)
	if err != nil || len(mine) != 1 || mine[0].Note.Value != 300 {
		t.Fatalf("change scan: %v %+v", err, mine)
	}
	// The disclosure alone opens the payee's commitment.
	d := res.Disclosure
	rho := got[0].Note.Rho
	if zk.NoteCommitment(&payee.PK, d.Value, 1, &rho, &d.Rand) != got[0].CM {
		t.Fatal("disclosure does not open the commitment")
	}
}

func TestConsolidate(t *testing.T) {
	p := spendFixture(t, 50, 900, 40)
	msg, value, err := BuildConsolidate(p)
	if err != nil || value != 90 {
		t.Fatalf("%v %d", err, value)
	}
	got, err := Scan(p.Keys, "c", map[string]uint32{"uxlcd": 1}, eventsFor(t, msg, 3))
	if err != nil || len(got) != 1 || got[0].Note.Value != 90 {
		t.Fatalf("%v %+v", err, got)
	}
	if _, _, err := BuildConsolidate(spendFixture(t, 5)); err == nil {
		t.Fatal("one note cannot be consolidated")
	}
}
