package facilitator

import (
	"context"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func unshieldFixture() (*ParsedTx, VerifyRequest, *Verifier) {
	tx := goodTx()
	tx.MsgTypeURL = MsgShieldedTypeURL
	// Only enough for the fee reserve: the payment itself comes from the pool.
	v := newVerifier(tx, fakeChain{balance: big.NewInt(50)}, fakeSig{})
	v.Policy.Flows = map[string]bool{FlowSend: true, FlowUnshield: true}
	v.Blobs = NewBlobStore()
	ref, _ := v.Blobs.Put([]byte("signed-tx-bytes"))
	req := goodReq()
	req.PaymentRequirements.Extra.Flow = FlowUnshield
	req.PaymentPayload.Accepted = req.PaymentRequirements
	req.PaymentPayload.Payload = CosmosPayload{Transport: TransportReference, KeyType: secp, Ref: ref}
	return tx, req, v
}

func TestUnshieldFlow(t *testing.T) {
	_, req, v := unshieldFixture()
	if r := v.Verify(context.Background(), req); !r.IsValid {
		t.Fatalf("expected valid, got %+v", r)
	}
	cases := map[string]struct {
		mutate func(*ParsedTx, *VerifyRequest, *Verifier)
		reason string
	}{
		"shields public funds": {func(tx *ParsedTx, _ *VerifyRequest, _ *Verifier) { tx.PublicIn = 1 }, ReasonUnexpectedMessages},
		"wrong recipient":      {func(tx *ParsedTx, _ *VerifyRequest, _ *Verifier) { tx.To = "x" }, ReasonRecipientMismatch},
		"wrong amount":         {func(tx *ParsedTx, _ *VerifyRequest, _ *Verifier) { tx.Amount = big.NewInt(999) }, ReasonAmountMismatch},
		"send tx":              {func(tx *ParsedTx, _ *VerifyRequest, _ *Verifier) { tx.MsgTypeURL = MsgSendTypeURL }, ReasonUnexpectedMessages},
		"flow disabled":        {func(_ *ParsedTx, _ *VerifyRequest, v *Verifier) { v.Policy.Flows = nil }, ReasonUnsupportedFlow},
		"unknown ref":          {func(_ *ParsedTx, r *VerifyRequest, _ *Verifier) { r.PaymentPayload.Payload.Ref = "00" }, ReasonUnknownReference},
	}
	for name, c := range cases {
		tx, req, v := unshieldFixture()
		c.mutate(tx, &req, v)
		v.Parser = fakeParser{tx}
		if got := v.Verify(context.Background(), req); got.InvalidReason != c.reason {
			t.Errorf("%s: want %s, got %+v", name, c.reason, got)
		}
	}
}

func TestSettleByReference(t *testing.T) {
	_, req, v := unshieldFixture()
	bc := &fakeBroadcaster{}
	s := &Settler{Verifier: v, Broadcaster: bc, Store: NewMemoryStore(), PollInterval: time.Millisecond}
	if r := s.Settle(context.Background(), req); !r.Success {
		t.Fatalf("%+v", r)
	}
	if r := s.Settle(context.Background(), req); !r.Duplicate || bc.broadcasts.Load() != 1 {
		t.Fatalf("must not pay twice: %+v", r)
	}
}

func TestUploadAndExpiry(t *testing.T) {
	_, _, v := unshieldFixture()
	now := t0
	v.Blobs.Now = func() time.Time { return now }
	h := (&Server{Verifier: v, UploadToken: "t"}).Handler()
	post := func(body string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer t")
		h.ServeHTTP(w, r)
		return w.Code
	}
	big1 := `{"tx":"` + base64.StdEncoding.EncodeToString(make([]byte, MaxRefTxBytes+1)) + `"}`
	if post(`{"tx":"aGVsbG8="}`) != 200 || post(big1) != 400 {
		t.Fatal("upload limits")
	}
	limited := false
	for range uploadBurst {
		limited = limited || post(`{"tx":"aGVsbG8="}`) == 429
	}
	if !limited {
		t.Fatal("no rate limit")
	}
	ref, _ := v.Blobs.Put([]byte("a"))
	now = now.Add(blobTTL)
	if _, ok := v.Blobs.Get(ref); ok {
		t.Fatal("expired blob returned")
	}
}

func TestAcceptedMustMatch(t *testing.T) {
	mutations := map[string]func(*PaymentRequirements){
		"amount":    func(a *PaymentRequirements) { a.Amount = "1" },
		"payTo":     func(a *PaymentRequirements) { a.PayTo = "chain1evil" },
		"timeout":   func(a *PaymentRequirements) { a.MaxTimeoutSeconds = 600 },
		"method":    func(a *PaymentRequirements) { a.Extra.Flow = FlowUnshield },
		"paymentId": func(a *PaymentRequirements) { a.Extra.PaymentID = "other" },
	}
	for name, mutate := range mutations {
		req := goodReq()
		mutate(&req.PaymentPayload.Accepted)
		got := newVerifier(goodTx(), okChain(), fakeSig{}).Verify(context.Background(), req)
		if got.InvalidReason != ReasonAcceptedMismatch {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}
