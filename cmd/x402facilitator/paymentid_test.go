package main

// The paymentId binds a payment to ONE request via the tx memo. It is required:
// without it any "x402:"-prefixed memo would pass and one payment could be
// replayed against any request.
//
//	go test -race -run PaymentID -count=1 ./cmd/x402facilitator
//
// Reuses newConcSettler, concRequest and concParser from settle_concurrent_test.go.

import (
	"context"
	"testing"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

func TestPaymentIDIsRequired(t *testing.T) {
	ctx := context.Background()
	b := &concBroadcaster{}
	s := newConcSettler(b)
	req, _ := concRequest()

	// Control: with the matching paymentId (the fake tx memo is "x402:abc") it verifies.
	req.PaymentRequirements.Extra.PaymentID = "abc"
	req.PaymentPayload.Accepted = req.PaymentRequirements
	if r := s.Verifier.Verify(ctx, req); !r.IsValid {
		t.Fatalf("control must verify: %+v", r)
	}

	// Missing / empty paymentId must be refused by both endpoints.
	req.PaymentRequirements.Extra.PaymentID = ""
	req.PaymentPayload.Accepted = req.PaymentRequirements
	if r := s.Verifier.Verify(ctx, req); r.IsValid || r.InvalidReason != facilitator.ReasonMemoMismatch {
		t.Fatalf("verify accepted a request with no paymentId: %+v", r)
	}
	if r := s.Settle(ctx, req); r.Success || r.ErrorReason != facilitator.ReasonMemoMismatch {
		t.Fatalf("settle accepted a request with no paymentId: %+v", r)
	}
	if b.calls.Load() != 0 {
		t.Fatal("a request with no paymentId reached the broadcaster")
	}
}

// The memo must EQUAL prefix+paymentId: a bare prefix, a longer memo, or a
// different id are all refused, even when the paymentId is missing.
func TestPaymentIDMemoMustMatchExactly(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct{ memo, paymentID string }{
		"bare prefix, no id":      {"x402:", ""},
		"bare prefix, with id":    {"x402:", "abc"},
		"memo longer than id":     {"x402:abc-extra", "abc"},
		"memo shorter than id":    {"x402:ab", "abc"},
		"different id":            {"x402:xyz", "abc"},
		"id without prefix":       {"abc", "abc"},
		"prefix with no id given": {"x402:abc", ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := newConcSettler(&concBroadcaster{})
			p := s.Verifier.Parser.(concParser)
			p.tx.Memo = tc.memo
			s.Verifier.Parser = p

			req, _ := concRequest()
			req.PaymentRequirements.Extra.PaymentID = tc.paymentID
			req.PaymentPayload.Accepted = req.PaymentRequirements
			if r := s.Verifier.Verify(ctx, req); r.IsValid || r.InvalidReason != facilitator.ReasonMemoMismatch {
				t.Fatalf("memo %q / paymentId %q must be refused: %+v", tc.memo, tc.paymentID, r)
			}
		})
	}
}
