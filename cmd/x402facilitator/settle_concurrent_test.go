package main

// Concurrency tests for Settler + PaymentStore. Hermetic: fake parser, signature
// verifier, chain reader and broadcaster, so the only thing under test is the
// claim/broadcast/confirm logic.
//
//	go test -race -run Concurrent -count=20 ./x402/facilitator

import (
	"context"
	"encoding/base64"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

const (
	concNetwork = "cosmos:test-1"
	concKeyType = "/cosmos.crypto.secp256k1.PubKey"
)

type concParser struct{ tx facilitator.ParsedTx }

func (p concParser) Parse(raw []byte) (*facilitator.ParsedTx, error) {
	c := p.tx
	c.Raw = raw
	return &c, nil
}

type concSig struct{}

func (concSig) Verify(context.Context, *facilitator.ParsedTx) error { return nil }

type concChain struct{}

func (concChain) Balance(context.Context, string, string) (*big.Int, error) {
	return big.NewInt(1_000_000_000_000), nil
}
func (concChain) IsModuleAccount(context.Context, string) (bool, error) { return false, nil }
func (concChain) Simulate(context.Context, []byte) (uint64, error)      { return 1000, nil }

// concBroadcaster counts Broadcast calls. The delay widens the race window so
// concurrent callers genuinely overlap. If failFirst is set, the first call
// fails without the tx landing.
type concBroadcaster struct {
	delay     time.Duration
	failFirst bool
	calls     atomic.Int64
	landed    atomic.Bool
}

func (b *concBroadcaster) Broadcast(_ context.Context, raw []byte) (string, error) {
	n := b.calls.Add(1)
	time.Sleep(b.delay)
	if b.failFirst && n == 1 {
		return "", errors.New("node unavailable")
	}
	b.landed.Store(true)
	return facilitator.TxHash(raw), nil
}

func (b *concBroadcaster) TxResult(context.Context, string) (bool, uint32, string, error) {
	return b.landed.Load(), 0, "", nil
}

func newConcSettler(b facilitator.Broadcaster) *facilitator.Settler {
	now := time.Unix(1_700_000_000, 0)
	v := &facilitator.Verifier{
		Policy: facilitator.Policy{
			Network:         concNetwork,
			Asset:           "uxlcd",
			AllowedKeyTypes: map[string]bool{concKeyType: true},
			MinRemaining:    5 * time.Second,
			MaxWindow:       5 * time.Minute,
			MemoPrefix:      "x402:",
		},
		Parser: concParser{tx: facilitator.ParsedTx{
			MsgCount: 1, MsgTypeURL: facilitator.MsgSendTypeURL,
			From: "cosmos1payer", To: "cosmos1payee", Denom: "uxlcd", Amount: big.NewInt(1000),
			Signer: "cosmos1payer", SignerKeyType: concKeyType, SignerCount: 1,
			Memo: "x402:abc", Unordered: true, Sequence: 0,
			TimeoutTimestamp: now.Add(30 * time.Second),
		}},
		Sig:   concSig{},
		Chain: concChain{},
		Now:   func() time.Time { return now },
	}
	return &facilitator.Settler{
		Verifier:       v,
		Broadcaster:    b,
		Store:          facilitator.NewMemoryStore(), // swap for the durable store when it exists
		PollInterval:   5 * time.Millisecond,
		ConfirmTimeout: 2 * time.Second,
	}
}

func concRequest() (facilitator.SettleRequest, []byte) {
	raw := []byte("signed-payment-bytes")
	return facilitator.SettleRequest{
		X402Version: 2,
		PaymentPayload: facilitator.PaymentPayload{
			X402Version: 2, Scheme: "exact", Network: concNetwork,
			Payload: facilitator.CosmosPayload{
				Transport: "inline", KeyType: concKeyType,
				Tx: base64.StdEncoding.EncodeToString(raw),
			},
		},
		PaymentRequirements: facilitator.PaymentRequirements{
			Scheme: "exact", Network: concNetwork, Amount: "1000", Asset: "uxlcd",
			PayTo: "cosmos1payee", MaxTimeoutSeconds: 60,
			Extra: facilitator.RequirementsExtra{Flow: "send", PaymentID: "abc"},
		},
	}, raw
}

// Many simultaneous /settle calls for ONE signed payment must broadcast exactly
// once. Every caller gets either the winner's success or "settlement_in_progress";
// nothing else, and never a second payment.
func TestConcurrentSettleBroadcastsOnce(t *testing.T) {
	const n = 50
	b := &concBroadcaster{delay: 50 * time.Millisecond}
	s := newConcSettler(b)
	req, raw := concRequest()
	wantHash := facilitator.TxHash(raw)

	start := make(chan struct{})
	results := make([]facilitator.SettleResponse, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start // release everyone together
			results[i] = s.Settle(context.Background(), req)
		}(i)
	}
	close(start)
	wg.Wait()

	successes := 0
	for i, r := range results {
		switch {
		case r.Success:
			successes++
			if r.Transaction != wantHash || r.Payer != "cosmos1payer" {
				t.Errorf("caller %d: success with wrong tx/payer: %+v", i, r)
			}
		case r.ErrorReason == facilitator.ReasonSettlementInProgress:
			// acceptable: another caller owns the claim
		default:
			t.Errorf("caller %d: unexpected failure %q", i, r.ErrorReason)
		}
	}
	if successes < 1 {
		t.Fatal("no caller got the success result")
	}
	if got := b.calls.Load(); got != 1 {
		t.Fatalf("SECURITY: payment was broadcast %d times, want exactly 1", got)
	}

	// A late retry returns the stored outcome and does not broadcast again.
	r := s.Settle(context.Background(), req)
	if !r.Success || r.Transaction != wantHash {
		t.Fatalf("late retry: %+v", r)
	}
	if got := b.calls.Load(); got != 1 {
		t.Fatalf("late retry re-broadcast: %d calls", got)
	}
}

// A failed broadcast that did not land must release the claim, so a retry can
// succeed; once it has succeeded, further retries must not broadcast again.
func TestSettleRetryAfterFailedBroadcast(t *testing.T) {
	b := &concBroadcaster{failFirst: true}
	s := newConcSettler(b)
	req, raw := concRequest()
	wantHash := facilitator.TxHash(raw)

	r1 := s.Settle(context.Background(), req)
	if r1.Success || r1.ErrorReason != facilitator.ReasonBroadcastFailed {
		t.Fatalf("first attempt: want broadcast_failed, got %+v", r1)
	}
	r2 := s.Settle(context.Background(), req)
	if !r2.Success || r2.Transaction != wantHash {
		t.Fatalf("retry after release should succeed: %+v", r2)
	}
	r3 := s.Settle(context.Background(), req)
	if !r3.Success || r3.Transaction != wantHash {
		t.Fatalf("third call should return the stored success: %+v", r3)
	}
	if got := b.calls.Load(); got != 2 {
		t.Fatalf("want 2 broadcast attempts (1 failed + 1 landed), got %d", got)
	}
}

// Different payments must not block each other.
func TestConcurrentSettleDifferentPaymentsIndependent(t *testing.T) {
	const n = 10
	b := &concBroadcaster{delay: 20 * time.Millisecond}
	s := newConcSettler(b)
	base, _ := concRequest()

	var wg sync.WaitGroup
	var okCount atomic.Int64
	for i := 0; i < n; i++ {
		req := base
		raw := []byte{byte(i), 1, 2, 3, 4, 5, 6, 7} // distinct signed bytes per payment
		req.PaymentPayload.Payload.Tx = base64.StdEncoding.EncodeToString(raw)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := s.Settle(context.Background(), req); r.Success {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != n || b.calls.Load() != n {
		t.Fatalf("want %d successes and %d broadcasts, got %d and %d", n, n, okCount.Load(), b.calls.Load())
	}
}
