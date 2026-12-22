package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

type fake struct {
	settle []facilitator.SettleResponse // answered in order
	seen   []facilitator.VerifyRequest
	paths  []string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req facilitator.VerifyRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.seen, f.paths = append(f.seen, req), append(f.paths, r.URL.Path)
	if r.URL.Path == "/verify" {
		_ = json.NewEncoder(w).Encode(facilitator.VerifyResponse{IsValid: true})
		return
	}
	_ = json.NewEncoder(w).Encode(f.settle[0])
	f.settle = f.settle[1:]
}

func setup(t *testing.T, f *fake) (http.Handler, facilitator.PaymentRequirements) {
	t.Helper()
	fs := httptest.NewServer(f)
	t.Cleanup(fs.Close)
	h := newServer(config{Network: "cosmos:test-1", Asset: "uxlcd", Price: "1000", PayTo: "payee",
		FacilitatorURL: fs.URL, UploadSecret: []byte("0123456789abcdef0123456789abcdef")}).handler()
	w := get(h, "")
	raw, _ := base64.StdEncoding.DecodeString(w.Header().Get("PAYMENT-REQUIRED"))
	var pr paymentRequired
	if w.Code != 402 || json.Unmarshal(raw, &pr) != nil || len(pr.Accepts) != 2 || pr.Accepts[1].Extra.UploadTicket == "" {
		t.Fatalf("challenge: %d %s", w.Code, raw)
	}
	return h, pr.Accepts[0]
}

func get(h http.Handler, sig string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/premium", nil)
	if sig != "" {
		r.Header.Set("PAYMENT-SIGNATURE", sig)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func sign(a facilitator.PaymentRequirements, tx string) string {
	b, _ := json.Marshal(facilitator.PaymentPayload{X402Version: 2, Accepted: a,
		Payload: facilitator.CosmosPayload{Transport: "inline", Tx: tx}})
	return base64.StdEncoding.EncodeToString(b)
}

func TestPaidOnceServedOnce(t *testing.T) {
	f := &fake{settle: []facilitator.SettleResponse{{Success: true, Transaction: "H"}}}
	h, offer := setup(t, f)
	cheap := offer
	cheap.Amount = "1"
	if w := get(h, sign(cheap, "a")); w.Code != 402 || len(f.seen) != 0 {
		t.Fatalf("a client must not set the price: %d, %d calls", w.Code, len(f.seen))
	}
	if w := get(h, sign(offer, "a")); w.Code != 200 || w.Header().Get("PAYMENT-RESPONSE") == "" {
		t.Fatalf("paid: %d %s", w.Code, w.Body)
	}
	if f.seen[0].PaymentRequirements.Amount != "1000" {
		t.Fatal("facilitator must get the server's requirements")
	}
	if w := get(h, sign(offer, "a")); w.Code != 402 {
		t.Fatalf("replay served: %d", w.Code)
	}
}

func TestUnknownOutcomeCanBeRetried(t *testing.T) {
	f := &fake{settle: []facilitator.SettleResponse{
		{ErrorReason: facilitator.ReasonConfirmTimeout},
		{ErrorReason: facilitator.ReasonAlreadySettled, Transaction: "H"},
	}}
	h, offer := setup(t, f)
	if w := get(h, sign(offer, "a")); w.Code != 402 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("pending: %d", w.Code)
	}
	if w := get(h, sign(offer, "b")); w.Code != 409 {
		t.Fatalf("second payment while pending: %d", w.Code)
	}
	if w := get(h, sign(offer, "a")); w.Code != 200 {
		t.Fatalf("retry after it landed: %d %s", w.Code, w.Body)
	}
	if got := f.paths; len(got) != 3 || got[2] != "/settle" {
		t.Fatalf("a retry must skip verify: %v", got)
	}
}

func TestSettledElsewhereIsNotServed(t *testing.T) {
	f := &fake{settle: []facilitator.SettleResponse{{ErrorReason: facilitator.ReasonAlreadySettled, Transaction: "H"}}}
	h, offer := setup(t, f)
	if w := get(h, sign(offer, "a")); w.Code != 402 {
		t.Fatalf("got %d", w.Code)
	}
}
