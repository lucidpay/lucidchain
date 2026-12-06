package main

// A retry after a confirmation timeout or a crash must not wait for the
// reconciler: it resolves the unfinished claim from the chain, or takes over an
// orphaned one, and never double-broadcasts.
//
//	go test -race -run 'Resume|Orphan|TakeOver' -count=3 ./cmd/x402facilitator
//
// Reuses newConcSettler, concRequest and concNetwork from settle_concurrent_test.go.

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

// resumeBroadcaster lets the test decide WHEN the tx lands.
type resumeBroadcaster struct {
	calls           atomic.Int64
	landed          atomic.Bool
	landOnBroadcast bool
}

func (b *resumeBroadcaster) Broadcast(_ context.Context, raw []byte) (string, error) {
	b.calls.Add(1)
	if b.landOnBroadcast {
		b.landed.Store(true)
	}
	return facilitator.TxHash(raw), nil
}

func (b *resumeBroadcaster) TxResult(context.Context, string) (bool, uint32, string, error) {
	return b.landed.Load(), 0, "", nil
}

// orphanKey is the key Settle uses for concRequest()'s payment.
func orphanKey(raw []byte) string {
	return fmt.Sprintf("%s|%s|%x", concNetwork, "cosmos1payer", sha256.Sum256(raw))
}

// Confirmation timeout, then the tx lands, then the client retries: the retry
// gets the real outcome at once, without a second broadcast.
func TestResumeAfterConfirmationTimeoutResolvesFromChain(t *testing.T) {
	ctx := context.Background()
	b := &resumeBroadcaster{}
	s := newConcSettler(b)
	s.ConfirmTimeout = 60 * time.Millisecond
	req, raw := concRequest()

	r1 := s.Settle(ctx, req)
	if r1.Success || r1.ErrorReason != facilitator.ReasonConfirmTimeout {
		t.Fatalf("first call should time out: %+v", r1)
	}

	b.landed.Store(true) // the tx lands after the client was told "timeout"

	r2 := s.Settle(ctx, req)
	if !r2.Success || r2.Transaction != facilitator.TxHash(raw) || r2.Duplicate {
		t.Fatalf("retry must resolve from the chain immediately: %+v", r2)
	}
	if b.calls.Load() != 1 {
		t.Fatalf("retry re-broadcast: %d calls", b.calls.Load())
	}
	if r3 := s.Settle(ctx, req); !r3.Success || !r3.Duplicate {
		t.Fatalf("third call should be the stored outcome: %+v", r3)
	}
}

// A claim whose settlement is still young may belong to a live call: stay
// "in progress" and do nothing.
func TestResumeLeavesYoungClaimAlone(t *testing.T) {
	ctx := context.Background()
	b := &resumeBroadcaster{landOnBroadcast: true}
	store := facilitator.NewMemoryStore()
	s := newConcSettler(b)
	s.Store, s.ResumeAfter = store, time.Hour
	req, raw := concRequest()

	if _, claimed, _ := store.Claim(ctx, orphanKey(raw)); !claimed { // "another process" holds it
		t.Fatal("seed claim")
	}
	r := s.Settle(ctx, req)
	if r.Success || r.ErrorReason != facilitator.ReasonSettlementInProgress {
		t.Fatalf("young claim must stay in progress: %+v", r)
	}
	if b.calls.Load() != 0 {
		t.Fatal("a young claim was taken over")
	}
}

// A crash left a claim behind and the tx never reached the chain. Once the
// claim is old enough, a retry takes it over and settles.
func TestOrphanedClaimIsTakenOver(t *testing.T) {
	ctx := context.Background()
	b := &resumeBroadcaster{landOnBroadcast: true}
	store := facilitator.NewMemoryStore()
	s := newConcSettler(b)
	s.Store, s.ResumeAfter = store, 30*time.Millisecond
	req, raw := concRequest()

	if _, claimed, _ := store.Claim(ctx, orphanKey(raw)); !claimed {
		t.Fatal("seed claim")
	}
	time.Sleep(60 * time.Millisecond) // now older than ResumeAfter

	r := s.Settle(ctx, req)
	if !r.Success || r.Transaction != facilitator.TxHash(raw) {
		t.Fatalf("takeover should settle: %+v", r)
	}
	if b.calls.Load() != 1 {
		t.Fatalf("want exactly 1 broadcast, got %d", b.calls.Load())
	}
}

// Many retries race for the same orphaned claim: exactly one takes it over.
func TestOrphanTakeOverIsExclusive(t *testing.T) {
	ctx := context.Background()
	b := &resumeBroadcaster{landOnBroadcast: true}
	store := facilitator.NewMemoryStore()
	s := newConcSettler(b)
	s.Store, s.ResumeAfter = store, 20*time.Millisecond
	req, raw := concRequest()

	if _, claimed, _ := store.Claim(ctx, orphanKey(raw)); !claimed {
		t.Fatal("seed claim")
	}
	time.Sleep(50 * time.Millisecond)

	const n = 30
	start := make(chan struct{})
	results := make([]facilitator.SettleResponse, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = s.Settle(ctx, req)
		}(i)
	}
	close(start)
	wg.Wait()

	successes := 0
	for i, r := range results {
		switch {
		case r.Success:
			successes++
		case r.ErrorReason == facilitator.ReasonSettlementInProgress:
		default:
			t.Errorf("caller %d: unexpected %+v", i, r)
		}
	}
	if successes < 1 {
		t.Fatal("nobody settled the orphaned claim")
	}
	if got := b.calls.Load(); got != 1 {
		t.Fatalf("SECURITY: orphaned payment broadcast %d times, want exactly 1", got)
	}
}

// A retry whose requirements do not match the tx must neither resolve nor take
// over anything.
func TestResumeRefusesMismatchedRequirements(t *testing.T) {
	ctx := context.Background()
	b := &resumeBroadcaster{landOnBroadcast: true}
	store := facilitator.NewMemoryStore()
	s := newConcSettler(b)
	s.Store, s.ResumeAfter = store, 10*time.Millisecond
	req, raw := concRequest()

	if _, claimed, _ := store.Claim(ctx, orphanKey(raw)); !claimed {
		t.Fatal("seed claim")
	}
	time.Sleep(30 * time.Millisecond)

	bad := req
	bad.PaymentRequirements.Amount = "999"
	if r := s.Settle(ctx, bad); r.Success || r.ErrorReason != facilitator.ReasonAmountMismatch {
		t.Fatalf("mismatched retry: %+v", r)
	}
	if b.calls.Load() != 0 {
		t.Fatal("a mismatched request triggered a takeover")
	}
	// The claim is still there for a matching request.
	if r := s.Settle(ctx, req); !r.Success {
		t.Fatalf("matching request should now take over and settle: %+v", r)
	}
}
