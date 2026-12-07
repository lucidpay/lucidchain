package main

// A payment whose tx is ALREADY on chain must never verify as valid or settle as
// success. Simulate skips the unordered-nonce check, so without an explicit chain
// lookup a replayed payment passes /verify, and when the store has no record of
// it (restart on the in-memory store, another instance, the payer broadcast it
// themselves) /settle used to answer success after the chain rejected the nonce.
//
//	go test -race -run 'AlreadyOnChain|LookupError|ServiceRejects|WithLookup' -count=1 ./cmd/x402facilitator
//
// Reuses lookupBroadcaster (lookup_test.go) and newConcSettler/concRequest.

import (
	"context"
	"errors"
	"testing"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

func TestAlreadyOnChainPaymentIsNeverSettled(t *testing.T) {
	ctx := context.Background()
	for _, reject := range []bool{false, true} {
		name := "lenient"
		if reject {
			name = "strict"
		}
		t.Run(name, func(t *testing.T) {
			b := &lookupBroadcaster{landOnBroadcast: true}
			b.landed.Store(true) // already on chain; the store below has NO record of it

			s := newConcSettler(b) // fresh store
			s.Verifier.Lookup = b
			s.RejectDuplicates = reject
			req, _ := concRequest()

			if v := s.Verifier.Verify(ctx, req); v.IsValid || v.InvalidReason != facilitator.ReasonAlreadySettled {
				t.Fatalf("SECURITY: /verify accepted a payment already on chain: %+v", v)
			}
			r := s.Settle(ctx, req)
			if r.Success || r.ErrorReason != facilitator.ReasonAlreadySettled {
				t.Fatalf("SECURITY: /settle answered %+v for a payment already on chain", r)
			}
			if b.calls.Load() != 0 {
				t.Fatal("an already-settled payment was broadcast again")
			}
		})
	}
}

// If we cannot find out whether it is already on chain, we do not accept it.
func TestLookupErrorFailsVerifyClosed(t *testing.T) {
	ctx := context.Background()
	b := &lookupBroadcaster{lookupErr: errors.New("node unavailable")}
	s := newConcSettler(b)
	s.Verifier.Lookup = b
	req, _ := concRequest()

	if v := s.Verifier.Verify(ctx, req); v.IsValid || v.InvalidReason != facilitator.ReasonInternal {
		t.Fatalf("verify must fail closed: %+v", v)
	}
	if r := s.Settle(ctx, req); r.Success || r.ErrorReason != facilitator.ReasonInternal {
		t.Fatalf("settle must fail closed: %+v", r)
	}
	if b.calls.Load() != 0 {
		t.Fatal("broadcast despite an unknown on-chain status")
	}
}

// The lookup must not get in the way of a normal settlement, and afterwards the
// same payment is refused.
func TestNormalSettleWorksWithLookupConfigured(t *testing.T) {
	ctx := context.Background()
	b := &lookupBroadcaster{landOnBroadcast: true}
	s := newConcSettler(b)
	s.Verifier.Lookup = b
	s.RejectDuplicates = true
	req, raw := concRequest()

	r := s.Settle(ctx, req)
	if !r.Success || r.Transaction != facilitator.TxHash(raw) {
		t.Fatalf("first settle: %+v", r)
	}
	if again := s.Settle(ctx, req); again.Success || again.ErrorReason != facilitator.ReasonAlreadySettled {
		t.Fatalf("second settle must be refused: %+v", again)
	}
	if v := s.Verifier.Verify(ctx, req); v.IsValid {
		t.Fatalf("a settled payment must no longer verify: %+v", v)
	}
	if b.calls.Load() != 1 {
		t.Fatalf("broadcast %d times", b.calls.Load())
	}
}

// The service refuses repeats unless -allow-duplicate-settle is given.
func TestServiceRejectsDuplicatesByDefault(t *testing.T) {
	res := testResolved(t)
	set, err := newAdapters(res, "cosmos", "my-testnet-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()

	if !buildSettler(res, set, &facilitator.Verifier{}).RejectDuplicates {
		t.Fatal("the service must refuse repeated settlements by default")
	}
	set.allowDuplicates = true
	if buildSettler(res, set, &facilitator.Verifier{}).RejectDuplicates {
		t.Fatal("-allow-duplicate-settle must restore the idempotent answer")
	}
}
