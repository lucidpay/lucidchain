package main

// Size and overflow tests. Every attacker-controlled size or number must be
// bounded, and a real PQ-sized payment must NOT be refused by any of those bounds.
//
//	go test -race -run 'Limits|Oversized|PQSized|HugeAmount|HugeMaxTimeout|BodyCap' -count=1 ./cmd/x402facilitator
//
// Reuses helpers from settle_concurrent_test.go (newConcSettler, concRequest,
// concBroadcaster).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

func withTx(req facilitator.SettleRequest, raw []byte) facilitator.SettleRequest {
	req.PaymentPayload.Payload.Tx = base64.StdEncoding.EncodeToString(raw)
	return req
}

// A payload bigger than MaxTxBytes is refused by BOTH verify and settle, before
// any decoding work and without touching the broadcaster.
func TestOversizedTxPayloadRejected(t *testing.T) {
	b := &concBroadcaster{}
	s := newConcSettler(b)
	req, _ := concRequest()
	req = withTx(req, make([]byte, facilitator.MaxTxBytes+1))

	if r := s.Verifier.Verify(context.Background(), req); r.IsValid || r.InvalidReason != facilitator.ReasonMalformedPayload {
		t.Fatalf("verify: %+v", r)
	}
	if r := s.Settle(context.Background(), req); r.Success || r.ErrorReason != facilitator.ReasonMalformedPayload {
		t.Fatalf("settle: %+v", r)
	}
	if b.calls.Load() != 0 {
		t.Fatal("oversized payload reached the broadcaster")
	}
}

// Real payment sizes must pass every bound: classic ~0.4 KB, ML-DSA-65 ~5.5 KB,
// and a generous multisig-sized ~40 KB, up to the cap.
func TestPQSizedPayloadAccepted(t *testing.T) {
	s := newConcSettler(&concBroadcaster{})
	base, _ := concRequest()
	for name, size := range map[string]int{
		"classic": 400, "ml-dsa-65": 5600, "ml-dsa-65 with long memo": 6200,
		"large multisig": 40 << 10, "exactly the cap": facilitator.MaxTxBytes,
	} {
		raw := bytes.Repeat([]byte{0x5A}, size)
		if r := s.Verifier.Verify(context.Background(), withTx(base, raw)); !r.IsValid {
			t.Errorf("%s (%d bytes) wrongly refused: %+v", name, size, r)
		}
	}
}

// A 100 000-digit amount must be rejected immediately, not parsed.
func TestHugeAmountStringRejectedFast(t *testing.T) {
	s := newConcSettler(&concBroadcaster{})
	req, _ := concRequest()
	req.PaymentRequirements.Amount = strings.Repeat("9", 100_000)

	start := time.Now()
	r := s.Verifier.Verify(context.Background(), req)
	if r.IsValid || r.InvalidReason != facilitator.ReasonAmountMismatch {
		t.Fatalf("got %+v", r)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("rejecting a huge amount took %s: it is being parsed", d)
	}

	// The boundary: 78 digits is still parsed (and then fails on mismatch),
	// 79 is refused outright; neither may panic.
	for _, n := range []int{1, 78, 79} {
		req.PaymentRequirements.Amount = strings.Repeat("9", n)
		if r := s.Verifier.Verify(context.Background(), req); r.IsValid {
			t.Fatalf("%d-digit amount must not verify against a 1000 tx", n)
		}
	}
}

// maxTimeoutSeconds is client-supplied. Values that overflow time.Duration when
// multiplied by time.Second must behave like "no tighter than the policy window".
func TestHugeMaxTimeoutSecondsDoesNotOverflow(t *testing.T) {
	s := newConcSettler(&concBroadcaster{})
	for _, secs := range []int64{math.MaxInt64, math.MaxInt64 / 1_000_000_000, math.MaxInt64/1_000_000_000 + 1, 1 << 62, 0, -1} {
		req, _ := concRequest()
		req.PaymentRequirements.MaxTimeoutSeconds = secs
		req.PaymentPayload.Accepted = req.PaymentRequirements
		// The fake tx expires in 30 s, inside the policy window (5 min), so every
		// one of these must verify. Before the fix the multiplication wrapped
		// around and could reject (or mis-compare) these.
		if r := s.Verifier.Verify(context.Background(), req); !r.IsValid {
			t.Errorf("maxTimeoutSeconds=%d: wrongly refused: %+v", secs, r)
		}
	}
	// And a genuinely tight window is still honoured: tx has 30 s left, so a
	// 10 s window must refuse it.
	req, _ := concRequest()
	req.PaymentRequirements.MaxTimeoutSeconds = 10
	req.PaymentPayload.Accepted = req.PaymentRequirements
	if r := s.Verifier.Verify(context.Background(), req); r.IsValid || r.InvalidReason != facilitator.ReasonExpiryTooFar {
		t.Fatalf("10 s window must refuse a tx with 30 s left: %+v", r)
	}
}

// The HTTP layer must refuse oversized request bodies.
func TestBodyCapRefusesHugeRequests(t *testing.T) {
	s := newConcSettler(&concBroadcaster{})
	h := (&facilitator.Server{Verifier: s.Verifier, Settler: s}).Handler()

	req, _ := concRequest()
	req.PaymentRequirements.Extra.PaymentID = strings.Repeat("x", 2<<20) // 2 MiB
	body, _ := json.Marshal(req)
	for _, path := range []string{"/verify", "/settle"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400 for a %d-byte body, got %d", path, len(body), rec.Code)
		}
	}

	// A normal PQ-sized request is well inside the cap.
	good, _ := concRequest()
	good = withTx(good, bytes.Repeat([]byte{0x5A}, 5600))
	body, _ = json.Marshal(good)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/verify", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PQ-sized request refused: %d %s", rec.Code, rec.Body.String())
	}
}
