package wallet

import (
	"testing"

	"github.com/lucidpay/lucidchain/x/shield/note"
)

func TestImportRecoversAnUnreadableNote(t *testing.T) {
	p := spendFixture(t, 700, 600)
	payee, _ := note.DeriveKeys([]byte("merchant-seed-merchant-seed-0000"))
	res, err := BuildTransfer(p, payee.Address(), 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	evs := eventsFor(t, res.Message, 2)
	evs[0].Attrs["ciphertext"] = "00" // the payer sent garbage

	h := NewHistory()
	h.addEvents(evs, payee, "c", map[string]uint32{"uxlcd": 1})
	if len(h.Unspent(payee, "uxlcd")) != 0 {
		t.Fatal("unreadable note found by scanning")
	}
	if err := h.Import(res.Disclosure, payee, "uxlcd", 1); err != nil {
		t.Fatal(err)
	}
	if got := h.Unspent(payee, "uxlcd"); len(got) != 1 || got[0].Note.Value != 1000 || got[0].Index != 2 {
		t.Fatalf("%+v", got)
	}
	bad := res.Disclosure
	bad.Value = 9999
	if h.Import(bad, payee, "uxlcd", 1) == nil {
		t.Fatal("a false disclosure was imported")
	}
}
