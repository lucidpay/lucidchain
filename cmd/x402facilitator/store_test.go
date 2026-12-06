package main

// Tests for the durable store (SQLite), the reconciler, and settlement
// idempotency across a restart.
//
//	go test -race -run 'SQLStore|Reconcile|AcrossRestart|WithSQLStore' -count=5 ./cmd/x402facilitator
//
// These reuse helpers from settle_concurrent_test.go in this package
// (newConcSettler, concRequest, concBroadcaster).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

func openSQLiteStore(t *testing.T, path string) (*facilitator.SQLStore, func()) {
	t.Helper()
	_, st, closeFn, err := openStore(context.Background(), "sqlite:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if st == nil {
		t.Fatal("expected a SQL store")
	}
	return st, closeFn
}

func TestSQLStoreClaimSemantics(t *testing.T) {
	ctx := context.Background()
	st, closeFn := openSQLiteStore(t, t.TempDir()+"/p.db")
	defer closeFn()

	if _, claimed, err := st.Claim(ctx, "k1"); err != nil || !claimed {
		t.Fatalf("first claim: claimed=%v err=%v", claimed, err)
	}
	if rec, claimed, err := st.Claim(ctx, "k1"); err != nil || claimed || rec.Done {
		t.Fatalf("second claim must report in-flight: claimed=%v done=%v err=%v", claimed, rec.Done, err)
	}

	want := facilitator.SettleResponse{Success: true, Payer: "p", Transaction: "H", Network: "n"}
	if err := st.Complete(ctx, "k1", want); err != nil {
		t.Fatal(err)
	}
	rec, claimed, err := st.Claim(ctx, "k1")
	if err != nil || claimed || !rec.Done || rec.Response != want {
		t.Fatalf("after complete: claimed=%v rec=%+v err=%v", claimed, rec, err)
	}

	// Release must never delete a completed record.
	if err := st.Release(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	if rec, claimed, _ := st.Claim(ctx, "k1"); claimed || !rec.Done {
		t.Fatal("Release deleted a completed record")
	}

	// Release of an unfinished claim allows a fresh claim.
	if _, claimed, _ := st.Claim(ctx, "k2"); !claimed {
		t.Fatal("k2 claim")
	}
	if err := st.Release(ctx, "k2"); err != nil {
		t.Fatal(err)
	}
	if _, claimed, _ := st.Claim(ctx, "k2"); !claimed {
		t.Fatal("claim after release should succeed")
	}

	if err := st.Complete(ctx, "never-claimed", want); !errors.Is(err, facilitator.ErrClaimMissing) {
		t.Fatalf("complete without claim: want ErrClaimMissing, got %v", err)
	}
}

func TestSQLStoreConcurrentClaim(t *testing.T) {
	ctx := context.Background()
	st, closeFn := openSQLiteStore(t, t.TempDir()+"/p.db")
	defer closeFn()

	const n = 50
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, claimed, err := st.Claim(ctx, "same-key")
			if err != nil {
				t.Error(err)
				return
			}
			if claimed {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners != 1 {
		t.Fatalf("SECURITY: %d callers won the same claim, want exactly 1", winners)
	}
}

func TestSQLStoreSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/p.db"
	want := facilitator.SettleResponse{Success: true, Payer: "p", Transaction: "H", Network: "n"}

	st, closeFn := openSQLiteStore(t, path)
	if _, claimed, _ := st.Claim(ctx, "inflight"); !claimed {
		t.Fatal("claim inflight")
	}
	if _, claimed, _ := st.Claim(ctx, "finished"); !claimed {
		t.Fatal("claim finished")
	}
	if err := st.Complete(ctx, "finished", want); err != nil {
		t.Fatal(err)
	}
	closeFn() // "crash"/restart

	st2, closeFn2 := openSQLiteStore(t, path)
	defer closeFn2()
	if rec, claimed, err := st2.Claim(ctx, "inflight"); err != nil || claimed || rec.Done {
		t.Fatalf("in-flight claim must survive restart: claimed=%v done=%v err=%v", claimed, rec.Done, err)
	}
	if rec, claimed, err := st2.Claim(ctx, "finished"); err != nil || claimed || !rec.Done || rec.Response != want {
		t.Fatalf("completed record must survive restart: claimed=%v rec=%+v err=%v", claimed, rec, err)
	}
}

// --- reconciler ------------------------------------------------------------

type recResult struct {
	found bool
	code  uint32
	err   error
}

type recBroadcaster struct{ results map[string]recResult }

func (recBroadcaster) Broadcast(context.Context, []byte) (string, error) {
	return "", errors.New("unused in reconcile tests")
}
func (b recBroadcaster) TxResult(_ context.Context, h string) (bool, uint32, string, error) {
	r := b.results[h]
	return r.found, r.code, "", r.err
}

// recKey builds a payment key exactly like the facilitator does, plus its tx hash.
func recKey(raw string) (key, hash string) {
	hash = facilitator.TxHash([]byte(raw)) // uppercase hex sha256
	return fmt.Sprintf("cosmos:test-1|cosmos1payer|%s", strings.ToLower(hash)), hash
}

func TestParsePaymentKey(t *testing.T) {
	key, hash := recKey("x")
	network, payer, got, err := facilitator.ParsePaymentKey(key)
	if err != nil || network != "cosmos:test-1" || payer != "cosmos1payer" || got != hash {
		t.Fatalf("got %q %q %q %v", network, payer, got, err)
	}
	for _, bad := range []string{"", "garbage", "a|b", "a|b|zz", "a|b|c|d"} {
		if _, _, _, err := facilitator.ParsePaymentKey(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestReconcile(t *testing.T) {
	ctx := context.Background()
	st, closeFn := openSQLiteStore(t, t.TempDir()+"/p.db")
	defer closeFn()

	t0 := time.Unix(1_700_000_000, 0)
	staleAfter := 15 * time.Minute

	okKey, okHash := recKey("landed-ok")
	failKey, failHash := recKey("landed-failed")
	goneKey, _ := recKey("never-landed")
	errKey, errHash := recKey("lookup-error")
	freshKey, freshHash := recKey("fresh")

	st.Now = func() time.Time { return t0 }
	for _, k := range []string{okKey, failKey, goneKey, errKey, "garbage-key"} {
		if _, claimed, err := st.Claim(ctx, k); err != nil || !claimed {
			t.Fatalf("seed claim %q: claimed=%v err=%v", k, claimed, err)
		}
	}
	st.Now = func() time.Time { return t0.Add(10 * time.Minute) } // not stale yet
	if _, claimed, _ := st.Claim(ctx, freshKey); !claimed {
		t.Fatal("seed fresh claim")
	}

	b := recBroadcaster{results: map[string]recResult{
		okHash:    {found: true, code: 0},
		failHash:  {found: true, code: 5},
		errHash:   {err: errors.New("node unavailable")},
		freshHash: {found: true, code: 0}, // would complete if it were (wrongly) touched
	}}

	res := facilitator.Reconcile(ctx, st, b, staleAfter, t0.Add(16*time.Minute))
	if res.Completed != 1 || res.Failed != 1 || res.Released != 1 || res.Skipped != 2 {
		t.Fatalf("result %+v (errs %v)", res, res.Errs)
	}

	// Landed with code 0 -> recorded as success with the right hash/payer/network.
	rec, claimed, _ := st.Claim(ctx, okKey)
	if claimed || !rec.Done || !rec.Response.Success || rec.Response.Transaction != okHash ||
		rec.Response.Payer != "cosmos1payer" || rec.Response.Network != "cosmos:test-1" {
		t.Fatalf("ok record: claimed=%v %+v", claimed, rec)
	}
	// Landed with a failure code -> recorded as tx_failed.
	rec, claimed, _ = st.Claim(ctx, failKey)
	if claimed || !rec.Done || rec.Response.Success || rec.Response.ErrorReason != facilitator.ReasonTxFailed || rec.Response.Transaction != failHash {
		t.Fatalf("failed record: claimed=%v %+v", claimed, rec)
	}
	// Lookup error -> untouched (still in flight).
	if rec, claimed, _ := st.Claim(ctx, errKey); claimed || rec.Done {
		t.Fatal("a claim whose lookup failed must be left untouched")
	}
	// Fresh claim -> untouched even though the fake says it landed.
	if rec, claimed, _ := st.Claim(ctx, freshKey); claimed || rec.Done {
		t.Fatal("a fresh claim must not be reconciled")
	}
	// Malformed key -> untouched.
	if rec, claimed, _ := st.Claim(ctx, "garbage-key"); claimed || rec.Done {
		t.Fatal("a malformed key must be left untouched")
	}
	// Never landed -> released: it can be claimed (and so retried) again.
	if _, claimed, _ := st.Claim(ctx, goneKey); !claimed {
		t.Fatal("a claim whose tx never landed should have been released")
	}
}

// --- settle end to end on the durable store ----------------------------------

func TestSettleConcurrentWithSQLStore(t *testing.T) {
	st, closeFn := openSQLiteStore(t, t.TempDir()+"/p.db")
	defer closeFn()

	b := &concBroadcaster{delay: 30 * time.Millisecond}
	s := newConcSettler(b)
	s.Store = st
	req, raw := concRequest()
	wantHash := facilitator.TxHash(raw)

	const n = 30
	start := make(chan struct{})
	results := make([]facilitator.SettleResponse, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = s.Settle(context.Background(), req)
		}(i)
	}
	close(start)
	wg.Wait()

	successes := 0
	for i, r := range results {
		switch {
		case r.Success && r.Transaction == wantHash:
			successes++
		case r.ErrorReason == facilitator.ReasonSettlementInProgress:
		default:
			t.Errorf("caller %d: unexpected result %+v", i, r)
		}
	}
	if successes < 1 {
		t.Fatal("no caller got the success result")
	}
	if got := b.calls.Load(); got != 1 {
		t.Fatalf("SECURITY: payment broadcast %d times on the SQL store, want exactly 1", got)
	}
}

// A payment settled before a restart must not be paid again after it.
func TestSettleIdempotentAcrossRestart(t *testing.T) {
	path := t.TempDir() + "/p.db"
	req, raw := concRequest()
	wantHash := facilitator.TxHash(raw)

	st1, close1 := openSQLiteStore(t, path)
	b1 := &concBroadcaster{}
	s1 := newConcSettler(b1)
	s1.Store = st1
	if r := s1.Settle(context.Background(), req); !r.Success || r.Transaction != wantHash {
		t.Fatalf("first settle: %+v", r)
	}
	close1() // process restarts here

	st2, close2 := openSQLiteStore(t, path)
	defer close2()
	b2 := &concBroadcaster{}
	s2 := newConcSettler(b2)
	s2.Store = st2
	r := s2.Settle(context.Background(), req)
	if !r.Success || r.Transaction != wantHash {
		t.Fatalf("after restart: %+v", r)
	}
	if got := b2.calls.Load(); got != 0 {
		t.Fatalf("SECURITY: payment was broadcast again after restart (%d calls)", got)
	}
}

// --- takeover ---------------------------------------------------------------

func TestSQLStoreTakeOver(t *testing.T) {
	ctx := context.Background()
	st, closeFn := openSQLiteStore(t, t.TempDir()+"/p.db")
	defer closeFn()

	t0 := time.Unix(1_700_000_000, 0)
	st.Now = func() time.Time { return t0 }
	if _, claimed, _ := st.Claim(ctx, "k"); !claimed {
		t.Fatal("seed claim")
	}

	// Not old enough yet.
	if ok, err := st.TakeOver(ctx, "k", t0.Add(-time.Second)); err != nil || ok {
		t.Fatalf("young claim taken over: ok=%v err=%v", ok, err)
	}

	// Old enough: the first caller wins and refreshes the age, the second loses.
	st.Now = func() time.Time { return t0.Add(100 * time.Second) }
	cutoff := t0.Add(50 * time.Second)
	if ok, err := st.TakeOver(ctx, "k", cutoff); err != nil || !ok {
		t.Fatalf("old claim not taken over: ok=%v err=%v", ok, err)
	}
	if ok, _ := st.TakeOver(ctx, "k", cutoff); ok {
		t.Fatal("a claim was taken over twice")
	}

	// Completed and unknown keys are never taken over.
	if err := st.Complete(ctx, "k", facilitator.SettleResponse{Success: true}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.TakeOver(ctx, "k", t0.Add(time.Hour)); ok {
		t.Fatal("a completed record was taken over")
	}
	if ok, _ := st.TakeOver(ctx, "missing", t0.Add(time.Hour)); ok {
		t.Fatal("a missing key was taken over")
	}
}

func TestSQLStoreTakeOverIsExclusive(t *testing.T) {
	ctx := context.Background()
	st, closeFn := openSQLiteStore(t, t.TempDir()+"/p.db")
	defer closeFn()

	t0 := time.Unix(1_700_000_000, 0)
	st.Now = func() time.Time { return t0 }
	if _, claimed, _ := st.Claim(ctx, "k"); !claimed {
		t.Fatal("seed claim")
	}
	st.Now = func() time.Time { return t0.Add(100 * time.Second) }

	const n = 30
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ok, err := st.TakeOver(ctx, "k", t0.Add(50*time.Second)); err == nil && ok {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners != 1 {
		t.Fatalf("SECURITY: %d callers took over the same claim, want exactly 1", winners)
	}
}
