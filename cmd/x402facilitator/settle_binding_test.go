package main

// A stored settlement belongs to ONE signed tx. Repeating /settle must never
// return that success for a request whose requirements differ from what the tx
// actually paid, and must say when an answer is a repeat.
//
//	go test -race -run 'SettleBinding|SettleDuplicate|SettleReject' -count=1 ./cmd/x402facilitator
//
// Reuses newConcSettler, concRequest and concBroadcaster from
// settle_concurrent_test.go.

import (
	"context"
	"testing"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

func TestSettleBindingRefusesStoredSuccessForOtherRequirements(t *testing.T) {
	ctx := context.Background()
	b := &concBroadcaster{}
	s := newConcSettler(b)
	base, raw := concRequest()
	wantHash := facilitator.TxHash(raw)

	first := s.Settle(ctx, base)
	if !first.Success || first.Duplicate {
		t.Fatalf("first settle: %+v", first)
	}

	cases := []struct {
		name   string
		mutate func(*facilitator.SettleRequest)
		reason string
	}{
		{"different recipient", func(r *facilitator.SettleRequest) { r.PaymentRequirements.PayTo = "cosmos1someoneelse" }, facilitator.ReasonRecipientMismatch},
		{"different amount", func(r *facilitator.SettleRequest) { r.PaymentRequirements.Amount = "999" }, facilitator.ReasonAmountMismatch},
		{"different paymentId", func(r *facilitator.SettleRequest) { r.PaymentRequirements.Extra.PaymentID = "another-request" }, facilitator.ReasonMemoMismatch},
		{"different asset", func(r *facilitator.SettleRequest) { r.PaymentRequirements.Asset = "ufake" }, facilitator.ReasonUnsupportedAsset},
		{"different scheme", func(r *facilitator.SettleRequest) { r.PaymentRequirements.Scheme = "upto" }, facilitator.ReasonUnsupportedScheme},
		{"payload claims another key type", func(r *facilitator.SettleRequest) {
			r.PaymentPayload.Payload.KeyType = "/cosmos.crypto.mldsa65.PubKey"
		}, facilitator.ReasonKeyTypeNotAllowed},
		{"different network", func(r *facilitator.SettleRequest) {
			r.PaymentRequirements.Network = "cosmos:other-2"
		}, facilitator.ReasonUnsupportedNetwork},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := base
			c.mutate(&req)
			// The client echoes the new offer, so only the signed tx can give it away.
			req.PaymentPayload.Accepted = req.PaymentRequirements
			r := s.Settle(ctx, req)
			if r.Success {
				t.Fatalf("SECURITY: a stored success was returned for a request that does not match the tx: %+v", r)
			}
			if r.ErrorReason != c.reason {
				t.Fatalf("want %q, got %+v", c.reason, r)
			}
		})
	}
	if got := b.calls.Load(); got != 1 {
		t.Fatalf("expected 1 broadcast in total, got %d", got)
	}

	// An accepted offer that differs from the requirements is refused too.
	bad := base
	bad.PaymentPayload.Accepted.Amount = "1"
	if r := s.Settle(ctx, bad); r.Success || r.ErrorReason != facilitator.ReasonAcceptedMismatch {
		t.Fatalf("want accepted mismatch, got %+v", r)
	}

	// The matching request still gets the stored answer.
	again := s.Settle(ctx, base)
	if !again.Success || again.Transaction != wantHash {
		t.Fatalf("matching repeat: %+v", again)
	}
}

func TestSettleDuplicateIsFlagged(t *testing.T) {
	ctx := context.Background()
	b := &concBroadcaster{}
	s := newConcSettler(b)
	req, raw := concRequest()

	first := s.Settle(ctx, req)
	second := s.Settle(ctx, req)
	if !first.Success || first.Duplicate {
		t.Fatalf("first must be a fresh success: %+v", first)
	}
	if !second.Success || !second.Duplicate || second.Transaction != facilitator.TxHash(raw) {
		t.Fatalf("second must be a flagged repeat of the same tx: %+v", second)
	}
	if b.calls.Load() != 1 {
		t.Fatalf("broadcast %d times", b.calls.Load())
	}
}

func TestSettleRejectDuplicatesMode(t *testing.T) {
	ctx := context.Background()
	b := &concBroadcaster{}
	s := newConcSettler(b)
	s.RejectDuplicates = true
	req, raw := concRequest()

	first := s.Settle(ctx, req)
	if !first.Success {
		t.Fatalf("first settle: %+v", first)
	}
	second := s.Settle(ctx, req)
	if second.Success || second.ErrorReason != facilitator.ReasonAlreadySettled || second.Transaction != facilitator.TxHash(raw) {
		t.Fatalf("second must be refused with already_settled and the original hash: %+v", second)
	}

	// Binding errors still take precedence over already_settled.
	other := req
	other.PaymentRequirements.Amount = "999"
	other.PaymentPayload.Accepted = other.PaymentRequirements
	if r := s.Settle(ctx, other); r.ErrorReason != facilitator.ReasonAmountMismatch {
		t.Fatalf("want amount_mismatch, got %+v", r)
	}
	if b.calls.Load() != 1 {
		t.Fatalf("broadcast %d times", b.calls.Load())
	}
}
