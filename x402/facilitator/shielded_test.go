package facilitator

import (
	"context"
	"encoding/binary"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

func le(d zk.Digest) []byte {
	b := make([]byte, 32)
	for i, x := range d {
		binary.LittleEndian.PutUint32(b[4*i:], x)
	}
	return b
}

func shieldedFixture(t *testing.T) (*ParsedTx, VerifyRequest, *Verifier) {
	t.Helper()
	keys, err := note.DeriveKeys(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	rho0, rho1 := zk.Digest{1}, zk.Digest{2}
	rnd := zk.NoteRand{3}
	cm := zk.NoteCommitment(&keys.PK, 1000, 1, &rho0, &rnd)

	tx, req, v := unshieldFixture()
	tx.To, tx.Amount = "", big.NewInt(0)
	tx.Nullifiers, tx.CmOut = [][]byte{le(rho0), le(rho1)}, [][]byte{le(cm), le(zk.Digest{4})}
	v.Policy.Flows[FlowShielded], v.Policy.ShieldAssetID = true, 1
	req.PaymentRequirements.Extra.Flow = FlowShielded
	req.PaymentRequirements.PayTo = keys.Address().String()
	req.PaymentPayload.Accepted = req.PaymentRequirements
	req.PaymentPayload.Payload.Disclosure = &Disclosure{Value: "1000", Rand: rnd}
	v.Parser = fakeParser{tx}
	v.Chain = fakeChain{balance: big.NewInt(50), moduleAcc: true} // must not be asked about a shielded payTo
	return tx, req, v
}

func TestShieldedFlow(t *testing.T) {
	_, req, v := shieldedFixture(t)
	if r := v.Verify(context.Background(), req); !r.IsValid {
		t.Fatalf("expected valid, got %+v", r)
	}
	other, _ := note.DeriveKeys([]byte(strings.Repeat("o", 32)))
	cases := map[string]struct {
		mutate func(*ParsedTx, *VerifyRequest, *Verifier)
		reason string
	}{
		"another payee": {func(_ *ParsedTx, r *VerifyRequest, _ *Verifier) {
			r.PaymentRequirements.PayTo = other.Address().String()
		}, ReasonRecipientMismatch},
		"price is higher": {func(_ *ParsedTx, r *VerifyRequest, _ *Verifier) { r.PaymentRequirements.Amount = "1001" }, ReasonAmountMismatch},
		"lied about value": {func(_ *ParsedTx, r *VerifyRequest, _ *Verifier) {
			r.PaymentRequirements.Amount = "1001"
			r.PaymentPayload.Payload.Disclosure.Value = "1001"
		}, ReasonRecipientMismatch},
		"wrong output":  {func(_ *ParsedTx, r *VerifyRequest, _ *Verifier) { r.PaymentPayload.Payload.Disclosure.Output = 1 }, ReasonRecipientMismatch},
		"wrong asset":   {func(_ *ParsedTx, _ *VerifyRequest, v *Verifier) { v.Policy.ShieldAssetID = 2 }, ReasonRecipientMismatch},
		"no disclosure": {func(_ *ParsedTx, r *VerifyRequest, _ *Verifier) { r.PaymentPayload.Payload.Disclosure = nil }, ReasonBadDisclosure},
		"public payout": {func(tx *ParsedTx, _ *VerifyRequest, _ *Verifier) { tx.Amount = big.NewInt(1) }, ReasonUnexpectedMessages},
		"not enabled":   {func(_ *ParsedTx, _ *VerifyRequest, v *Verifier) { delete(v.Policy.Flows, FlowShielded) }, ReasonUnsupportedFlow},
	}
	for name, c := range cases {
		tx, req, v := shieldedFixture(t)
		c.mutate(tx, &req, v)
		req.PaymentPayload.Accepted = req.PaymentRequirements
		v.Parser = fakeParser{tx}
		if got := v.Verify(context.Background(), req); got.InvalidReason != c.reason {
			t.Errorf("%s: want %s, got %+v", name, c.reason, got)
		}
	}
}

// One facilitator serves standard and shielded wallets at the same time.
func TestAllMethodsSideBySide(t *testing.T) {
	_, shielded, v := shieldedFixture(t)
	if r := v.Verify(context.Background(), shielded); !r.IsValid {
		t.Fatalf("shielded: %+v", r)
	}
	v.Parser, v.Chain = fakeParser{goodTx()}, okChain()
	if r := v.Verify(context.Background(), goodReq()); !r.IsValid {
		t.Fatalf("send on the same verifier: %+v", r)
	}
	_, unshield, u := unshieldFixture()
	v.Parser, v.Blobs = u.Parser, u.Blobs
	if r := v.Verify(context.Background(), unshield); !r.IsValid {
		t.Fatalf("unshield on the same verifier: %+v", r)
	}
	w := httptest.NewRecorder()
	(&Server{Verifier: v}).Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/supported", nil))
	for _, m := range []string{`"send"`, `"unshield"`, `"shielded"`} {
		if !strings.Contains(w.Body.String(), m) {
			t.Errorf("/supported lacks %s: %s", m, w.Body)
		}
	}
}
