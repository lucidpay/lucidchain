package main

// An UNKNOWN tx lookup (node error, or tx indexing disabled) must never be read
// as "the tx did not land": no release, no takeover, no re-broadcast, no
// "failed" answer for a payment that may have been made.
//
//	go test -race -run 'Lookup|IndexingDisabled' -count=3 ./cmd/x402facilitator
//
// Reuses newConcSettler, concRequest and orphanKey from the other test files here.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

type lookupBroadcaster struct {
	calls           atomic.Int64
	broadcastErr    error
	lookupErr       error        // permanent lookup failure
	transientLookup atomic.Int64 // this many lookups fail, then they work
	landOnBroadcast bool
	landed          atomic.Bool
}

func (b *lookupBroadcaster) Broadcast(_ context.Context, raw []byte) (string, error) {
	b.calls.Add(1)
	if b.broadcastErr != nil {
		return "", b.broadcastErr
	}
	if b.landOnBroadcast {
		b.landed.Store(true)
	}
	return facilitator.TxHash(raw), nil
}

func (b *lookupBroadcaster) TxResult(context.Context, string) (bool, uint32, string, error) {
	if b.lookupErr != nil {
		return false, 0, "", b.lookupErr
	}
	if b.transientLookup.Load() > 0 {
		b.transientLookup.Add(-1)
		return false, 0, "", errors.New("temporary node error")
	}
	return b.landed.Load(), 0, "", nil
}

func claimStillUnfinished(t *testing.T, store facilitator.PaymentStore, raw []byte) {
	t.Helper()
	rec, claimed, err := store.Claim(context.Background(), orphanKey(raw))
	if err != nil || claimed || rec.Done {
		t.Fatalf("the claim must be kept unfinished: claimed=%v done=%v err=%v", claimed, rec.Done, err)
	}
}

// With tx indexing disabled the lookup can never succeed: fail fast with a clear
// reason (not a 15-second "confirmation_timeout") and keep the claim.
func TestIndexingDisabledFailsFastAndKeepsClaim(t *testing.T) {
	b := &lookupBroadcaster{
		landOnBroadcast: true,
		lookupErr:       fmt.Errorf("%w: transaction indexing is disabled", facilitator.ErrTxIndexingDisabled),
	}
	store := facilitator.NewMemoryStore()
	s := newConcSettler(b)
	s.Store, s.ConfirmTimeout = store, 2*time.Second
	req, raw := concRequest()

	start := time.Now()
	r := s.Settle(context.Background(), req)
	if r.Success || r.ErrorReason != facilitator.ReasonTxLookupUnavailable {
		t.Fatalf("want tx_lookup_unavailable, got %+v", r)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("took %s: it waited for the confirm timeout instead of failing fast", d)
	}
	if b.calls.Load() != 1 {
		t.Fatalf("broadcast %d times", b.calls.Load())
	}
	claimStillUnfinished(t, store, raw)
}

// A failing lookup on an old unfinished claim must not trigger a takeover: we
// cannot tell whether the first copy landed.
func TestLookupErrorNeverTakesOver(t *testing.T) {
	ctx := context.Background()
	b := &lookupBroadcaster{lookupErr: errors.New("node unavailable"), landOnBroadcast: true}
	store := facilitator.NewMemoryStore()
	s := newConcSettler(b)
	s.Store, s.ResumeAfter = store, 10*time.Millisecond
	req, raw := concRequest()

	if _, claimed, _ := store.Claim(ctx, orphanKey(raw)); !claimed {
		t.Fatal("seed claim")
	}
	time.Sleep(30 * time.Millisecond) // old enough to be taken over IF the lookup said "not found"

	r := s.Settle(ctx, req)
	if r.Success || r.ErrorReason != facilitator.ReasonTxLookupUnavailable {
		t.Fatalf("want tx_lookup_unavailable, got %+v", r)
	}
	if b.calls.Load() != 0 {
		t.Fatal("SECURITY: re-broadcast although the lookup could not tell whether the tx had landed")
	}
	claimStillUnfinished(t, store, raw)
}

// Broadcast errors plus an unknown lookup must NOT be reported as
// "broadcast_failed" with the claim released: the payment may have been made.
func TestBroadcastErrorWithUnknownLookupKeepsClaim(t *testing.T) {
	b := &lookupBroadcaster{broadcastErr: errors.New("connection reset"), lookupErr: errors.New("node unavailable")}
	store := facilitator.NewMemoryStore()
	s := newConcSettler(b)
	s.Store = store
	req, raw := concRequest()

	r := s.Settle(context.Background(), req)
	if r.ErrorReason != facilitator.ReasonTxLookupUnavailable {
		t.Fatalf("want tx_lookup_unavailable, got %+v", r)
	}
	claimStillUnfinished(t, store, raw)
}

// A few transient lookup errors must not abort a settlement that lands.
func TestTransientLookupErrorsDoNotAbortPolling(t *testing.T) {
	b := &lookupBroadcaster{landOnBroadcast: true}
	b.transientLookup.Store(3)
	s := newConcSettler(b)
	req, _ := concRequest()

	if r := s.Settle(context.Background(), req); !r.Success {
		t.Fatalf("transient errors aborted the settlement: %+v", r)
	}
}

// If the lookup never answers at all, say so, instead of "confirmation_timeout".
func TestPersistentLookupErrorIsReportedAtTimeout(t *testing.T) {
	b := &lookupBroadcaster{lookupErr: errors.New("node unavailable"), landOnBroadcast: true}
	s := newConcSettler(b)
	s.ConfirmTimeout = 80 * time.Millisecond
	req, _ := concRequest()

	if r := s.Settle(context.Background(), req); r.ErrorReason != facilitator.ReasonTxLookupUnavailable {
		t.Fatalf("want tx_lookup_unavailable, got %+v", r)
	}
}
