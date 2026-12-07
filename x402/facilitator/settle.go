package facilitator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

// Settle-time reason codes.
const (
	ReasonSettlementInProgress = "settlement_in_progress"
	ReasonBroadcastFailed      = "broadcast_failed"
	ReasonTxFailed             = "tx_failed"
	ReasonConfirmTimeout       = "confirmation_timeout"

	// ReasonTxLookupUnavailable means the node could not tell whether the tx
	// landed (lookup error, or tx indexing disabled). The claim is KEPT: the tx
	// may well have landed, so it is never released or re-broadcast on this basis.
	ReasonTxLookupUnavailable = "tx_lookup_unavailable"
)

// ErrTxIndexingDisabled is returned (wrapped) by a Broadcaster's TxResult when
// the node cannot look transactions up by hash, e.g. CometBFT with
// [tx_index] indexer = "null". Settlement cannot be confirmed against such a node.
var ErrTxIndexingDisabled = errors.New("node transaction indexing is disabled")

func hashBytes(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// TxHash is the CometBFT transaction hash of raw tx bytes (uppercase hex SHA-256).
func TxHash(raw []byte) string { return strings.ToUpper(hex.EncodeToString(hashBytes(raw))) }

// Settler verifies, broadcasts and confirms a payment exactly once.
type Settler struct {
	Verifier       *Verifier
	Broadcaster    Broadcaster
	Store          PaymentStore
	PollInterval   time.Duration // default 500ms
	ConfirmTimeout time.Duration // default 15s

	// ResumeAfter is how old an unfinished claim must be before a retry may take
	// it over (no live settlement can still own it). Default: ConfirmTimeout +
	// 15s. Only stores implementing ClaimTaker support takeover.
	ResumeAfter time.Duration

	// RejectDuplicates makes a repeated /settle of an already-settled payment
	// answer {success:false, errorReason:"already_settled"} (with the original
	// tx hash) instead of repeating the success. Use it when the resource server
	// does not itself remember which paymentIds it has already served.
	RejectDuplicates bool

	// Logf, if set, receives operational warnings (failed tx lookups). Optional.
	Logf func(format string, args ...any)
}

func (s *Settler) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// ClaimTaker is implemented by stores that can hand an orphaned claim (a crashed
// or timed-out settlement) to a new owner.
type ClaimTaker interface {
	// TakeOver atomically re-owns an unfinished claim created at or before
	// olderThan and refreshes its age, so exactly one caller wins. It reports
	// whether the caller now owns the claim.
	TakeOver(ctx context.Context, key string, olderThan time.Time) (bool, error)
}

func (s *Settler) confirmTimeout() time.Duration {
	if s.ConfirmTimeout > 0 {
		return s.ConfirmTimeout
	}
	return 15 * time.Second
}

// detach keeps store bookkeeping alive when the caller's request context is
// cancelled (client hung up): a lost Release/Complete would leave the claim
// stuck until a takeover or the reconciler.
func detach(ctx context.Context) context.Context { return context.WithoutCancel(ctx) }

// Settle is idempotent: the same signed tx always maps to the same record, and
// a second call returns the first call's outcome instead of paying twice. The
// chain also rejects a repeated (sender, timeout_timestamp) pair, which is a
// second line of defence.
//
// A retry that finds an UNFINISHED claim (earlier call timed out or crashed)
// resolves it immediately instead of waiting for the reconciler: it looks the tx
// up on chain and records the outcome if it landed; if not, and the claim is old
// enough that no live settlement can own it, it takes the claim over and
// settles. Re-broadcasting identical bytes is safe (same tx hash; the chain
// rejects a repeated (sender, timeout_timestamp)).
func (s *Settler) Settle(ctx context.Context, req SettleRequest) SettleResponse {
	network := req.PaymentRequirements.Network
	fail := func(reason, payer string) SettleResponse {
		return SettleResponse{Success: false, ErrorReason: reason, Payer: payer, Network: network}
	}

	// Wrong protocol version: refuse before any decoding or claiming.
	if reason := s.Verifier.checkVersion(req); reason != "" {
		return fail(reason, "")
	}

	// Cheap decode first so we can claim before doing any chain work.
	raw, ok := decodeTxPayload(req.PaymentPayload.Payload.Tx)
	if !ok {
		return fail(ReasonMalformedPayload, "")
	}
	tx, err := s.Verifier.Parser.Parse(raw)
	if err != nil || tx == nil {
		return fail(ReasonMalformedPayload, "")
	}
	key := paymentKey(network, tx)
	hash := TxHash(raw)

	rec, claimed, err := s.Store.Claim(ctx, key)
	if err != nil {
		return fail(ReasonInternal, tx.From)
	}
	if !claimed {
		// A stored outcome (or an unfinished claim) belongs to ONE signed tx, but
		// THIS request may carry different requirements (another resource,
		// amount, recipient, paymentId). Never act on it without checking.
		if reason := s.Verifier.bindingReason(req, tx); reason != "" {
			return fail(reason, tx.From)
		}
		if rec.Done {
			if s.RejectDuplicates && rec.Response.Success {
				return SettleResponse{Success: false, ErrorReason: ReasonAlreadySettled,
					Payer: rec.Response.Payer, Transaction: rec.Response.Transaction, Network: network}
			}
			resp := rec.Response
			resp.Duplicate = true
			return resp
		}

		// Unfinished claim: resolve it now.
		switch resp, outcome := s.resolveFromChain(ctx, key, tx, hash, network); outcome {
		case lookupResolved:
			return resp
		case lookupFailed:
			// We cannot tell whether it landed, so we must not take over (a
			// re-broadcast) or release. Keep the claim.
			return fail(ReasonTxLookupUnavailable, tx.From)
		}
		if !s.takeOver(ctx, key) {
			return fail(ReasonSettlementInProgress, tx.From) // a live settlement may still own it
		}
		// We now own the claim: continue exactly like a fresh settlement.
	}

	return s.run(ctx, req, tx, raw, hash, key, network, fail)
}

type lookupOutcome int

const (
	lookupNotFound lookupOutcome = iota // the node says the tx is not on chain
	lookupResolved                      // it landed; the outcome was recorded
	lookupFailed                        // the lookup itself failed: UNKNOWN
)

// resolveFromChain records and returns the outcome if the tx has already landed.
func (s *Settler) resolveFromChain(ctx context.Context, key string, tx *ParsedTx, hash, network string) (SettleResponse, lookupOutcome) {
	found, code, _, err := s.Broadcaster.TxResult(ctx, hash)
	if err != nil {
		s.logf("x402: tx lookup failed for %s: %v", hash, err)
		return SettleResponse{}, lookupFailed
	}
	if !found {
		return SettleResponse{}, lookupNotFound
	}
	if code != 0 {
		return s.finish(ctx, key, SettleResponse{Success: false, ErrorReason: ReasonTxFailed, Payer: tx.From, Transaction: hash, Network: network}), lookupResolved
	}
	return s.finish(ctx, key, SettleResponse{Success: true, Payer: tx.From, Transaction: hash, Network: network}), lookupResolved
}

// takeOver reports whether this caller now owns an unfinished, old-enough claim.
func (s *Settler) takeOver(ctx context.Context, key string) bool {
	tk, ok := s.Store.(ClaimTaker)
	if !ok {
		return false
	}
	after := s.ResumeAfter
	if after <= 0 {
		after = s.confirmTimeout() + 15*time.Second
	}
	taken, err := tk.TakeOver(ctx, key, time.Now().Add(-after))
	return err == nil && taken
}

// run is the owner path: we hold the claim and must either Complete or Release it
// (or, after a confirmation timeout, leave it for a retry to resolve).
func (s *Settler) run(ctx context.Context, req SettleRequest, tx *ParsedTx, raw []byte, hash, key, network string, fail func(reason, payer string) SettleResponse) SettleResponse {
	if _, vr := s.Verifier.verify(ctx, req); !vr.IsValid {
		_ = s.Store.Release(detach(ctx), key)
		return fail(vr.InvalidReason, tx.From)
	}

	if _, err := s.Broadcaster.Broadcast(ctx, raw); err != nil {
		// The error may be ambiguous (timeout after acceptance). Check whether the
		// tx landed before deciding it did not.
		found, code, _, qerr := s.Broadcaster.TxResult(ctx, hash)
		switch {
		case qerr != nil:
			// Cannot tell whether it landed: releasing the claim here could
			// report "failed" for a payment that was in fact made.
			s.logf("x402: broadcast error (%v) and tx lookup failed for %s: %v", err, hash, qerr)
			return fail(ReasonTxLookupUnavailable, tx.From)
		case found && code == 0:
			return s.finish(ctx, key, SettleResponse{Success: true, Payer: tx.From, Transaction: hash, Network: network})
		case found:
			return s.finish(ctx, key, SettleResponse{Success: false, ErrorReason: ReasonTxFailed, Payer: tx.From, Transaction: hash, Network: network})
		}
		_ = s.Store.Release(detach(ctx), key)
		return fail(ReasonBroadcastFailed, tx.From)
	}

	interval, timeout := s.PollInterval, s.confirmTimeout()
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(interval)
	defer tick.Stop()

	var lookupErr error
	// Leave the claim in place on timeout: the tx may still land. A retry
	// resolves it from the chain (or takes it over once it is old enough).
	timedOut := func() SettleResponse {
		if lookupErr != nil {
			return fail(ReasonTxLookupUnavailable, tx.From) // we never got an answer at all
		}
		return fail(ReasonConfirmTimeout, tx.From)
	}
	for {
		found, code, _, err := s.Broadcaster.TxResult(ctx, hash)
		if err == nil && found {
			if code != 0 {
				return s.finish(ctx, key, SettleResponse{Success: false, ErrorReason: ReasonTxFailed, Payer: tx.From, Transaction: hash, Network: network})
			}
			return s.finish(ctx, key, SettleResponse{Success: true, Payer: tx.From, Transaction: hash, Network: network})
		}
		if err != nil {
			lookupErr = err
			s.logf("x402: tx lookup failed for %s: %v", hash, err)
			if errors.Is(err, ErrTxIndexingDisabled) {
				return fail(ReasonTxLookupUnavailable, tx.From) // will never succeed: do not wait
			}
		} else {
			lookupErr = nil
		}
		select {
		case <-ctx.Done():
			return timedOut()
		case <-deadline.C:
			return timedOut()
		case <-tick.C:
		}
	}
}

func (s *Settler) finish(ctx context.Context, key string, resp SettleResponse) SettleResponse {
	_ = s.Store.Complete(detach(ctx), key, resp)
	return resp
}

// MemoryStore is an in-process PaymentStore for tests and single-node use.
// Production needs a durable store (SQL/Redis) so claims survive restarts.
type MemoryStore struct {
	mu      sync.Mutex
	recs    map[string]SettleRecord
	created map[string]time.Time
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{recs: map[string]SettleRecord{}, created: map[string]time.Time{}}
}

func (m *MemoryStore) Claim(_ context.Context, key string) (SettleRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.recs[key]; ok {
		return r, false, nil
	}
	m.recs[key] = SettleRecord{}
	m.created[key] = time.Now()
	return SettleRecord{}, true, nil
}

func (m *MemoryStore) Complete(_ context.Context, key string, resp SettleResponse) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs[key] = SettleRecord{Done: true, Response: resp}
	return nil
}

func (m *MemoryStore) Release(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.recs[key]; ok && !r.Done {
		delete(m.recs, key)
		delete(m.created, key)
	}
	return nil
}

// TakeOver implements ClaimTaker.
func (m *MemoryStore) TakeOver(_ context.Context, key string, olderThan time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[key]
	if !ok || r.Done || m.created[key].After(olderThan) {
		return false, nil
	}
	m.created[key] = time.Now()
	return true, nil
}
