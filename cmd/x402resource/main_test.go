package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	h := start(t, config{Network: "cosmos:test-1", Asset: "uxlcd", Price: "1000", PayTo: "payee",
		FacilitatorURL: fs.URL, UploadSecret: []byte("0123456789abcdef0123456789abcdef"), Records: t.TempDir()}).handler()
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

func start(t *testing.T, cfg config) *server {
	t.Helper()
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.lock.Close() })
	return s
}

func offers(t *testing.T, h http.Handler) []facilitator.PaymentRequirements {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(get(h, "").Header().Get("PAYMENT-REQUIRED"))
	var pr paymentRequired
	if json.Unmarshal(raw, &pr) != nil || len(pr.Accepts) == 0 {
		t.Fatalf("offers: %s", raw)
	}
	return pr.Accepts
}

func TestStateSurvivesRestart(t *testing.T) {
	f := &fake{settle: []facilitator.SettleResponse{
		{ErrorReason: facilitator.ReasonConfirmTimeout},
		{ErrorReason: facilitator.ReasonAlreadySettled, Transaction: "H"},
	}}
	fs := httptest.NewServer(f)
	defer fs.Close()
	cfg := config{Network: "cosmos:test-1", Asset: "uxlcd", Price: "1000", PayTo: "payee", FacilitatorURL: fs.URL, Records: t.TempDir()}

	first := start(t, cfg)
	offer := offers(t, first.handler())[0]
	if _, err := newServer(cfg); err == nil {
		t.Fatal("a second server on the same records must be refused")
	}
	restart := func(old *server) *server { old.lock.Close(); return start(t, cfg) }

	second := restart(first) // an open offer can still be paid
	if w := get(second.handler(), sign(offer, "a")); w.Code != 402 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("pending: %d %s", w.Code, w.Body)
	}
	third := restart(second) // and an unresolved payment can still be claimed
	if w := get(third.handler(), sign(offer, "a")); w.Code != 200 {
		t.Fatalf("retry after restart: %d %s", w.Code, w.Body)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.Records, offer.Extra.PaymentID+".json"))
	var got session
	if err != nil || json.Unmarshal(raw, &got) != nil || got.Status != statusServed || got.Transaction != "H" {
		t.Fatalf("record: %v %s", err, raw)
	}
	fourth := restart(third) // and it is served only once
	if w := get(fourth.handler(), sign(offer, "a")); w.Code != 402 {
		t.Fatalf("replay after restart: %d", w.Code)
	}
}

func TestNothingSettlesUnlessRecorded(t *testing.T) {
	f := &fake{}
	fs := httptest.NewServer(f)
	defer fs.Close()
	cfg := config{Network: "cosmos:test-1", Asset: "uxlcd", Price: "1000", PayTo: "payee", ShieldedPayTo: "lcshield1x",
		FacilitatorURL: fs.URL, UploadSecret: []byte("0123456789abcdef0123456789abcdef"), Records: filepath.Join(t.TempDir(), "r")}
	h := start(t, cfg).handler()
	all := offers(t, h)
	if len(all) != 3 || all[0].PayTo != "payee" || all[2].PayTo != "lcshield1x" {
		t.Fatalf("offers: %+v", all)
	}
	// Break the directory: writes now fail.
	if err := os.RemoveAll(cfg.Records); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Records, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if w := get(h, sign(all[2], "a")); w.Code != 503 || len(f.paths) != 1 || f.paths[0] != "/verify" {
		t.Fatalf("must not settle: %d %v", w.Code, f.paths)
	}
}
