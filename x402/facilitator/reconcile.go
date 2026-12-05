package facilitator

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ClaimLister is implemented by durable stores that can list unfinished claims.
type ClaimLister interface {
	StaleClaims(ctx context.Context, olderThan time.Time, limit int) ([]string, error)
}

// ParsePaymentKey splits a key made by paymentKey ("network|payer|hex(sha256(raw))")
// and returns the CometBFT tx hash (uppercase hex), which is derived from it.
func ParsePaymentKey(key string) (network, payer, txHash string, err error) {
	parts := strings.Split(key, "|")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || len(parts[2]) != 64 {
		return "", "", "", fmt.Errorf("malformed payment key %q", key)
	}
	return parts[0], parts[1], strings.ToUpper(parts[2]), nil
}

// ReconcileResult summarises one reconciliation pass.
type ReconcileResult struct {
	Completed int // landed with code 0: recorded as success
	Failed    int // landed with a non-zero code: recorded as tx_failed
	Released  int // never landed: claim released so the payment can be retried
	Skipped   int // could not be resolved this pass (lookup error, bad key)
	Errs      []error
}

// Reconcile resolves claims that were left unfinished (process crash, or a
// confirmation timeout that left the claim in place on purpose). For each claim
// older than staleAfter it looks the tx up by hash:
//
//   - found, code 0  -> Complete as success
//   - found, code!=0 -> Complete as tx_failed
//   - not found      -> Release (the tx can be re-submitted)
//   - lookup error   -> leave untouched; try again next pass
//
// staleAfter must exceed the longest time a tx can still land (the unordered
// timeout window plus the confirm timeout); main.go enforces this. Releasing a
// claim whose tx is somehow still valid is not a double-spend risk anyway: a
// re-broadcast sends identical bytes and the chain rejects the repeated
// (sender, timeout_timestamp) pair.
func Reconcile(ctx context.Context, store interface {
	PaymentStore
	ClaimLister
}, b Broadcaster, staleAfter time.Duration, now time.Time) ReconcileResult {
	var res ReconcileResult
	keys, err := store.StaleClaims(ctx, now.Add(-staleAfter), 100)
	if err != nil {
		res.Errs = append(res.Errs, err)
		return res
	}
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		network, payer, hash, err := ParsePaymentKey(key)
		if err != nil {
			res.Skipped++
			res.Errs = append(res.Errs, err)
			continue
		}
		found, code, _, qerr := b.TxResult(ctx, hash)
		if qerr != nil {
			res.Skipped++
			res.Errs = append(res.Errs, fmt.Errorf("tx lookup %s: %w", hash, qerr))
			continue
		}
		switch {
		case found && code == 0:
			err = store.Complete(ctx, key, SettleResponse{Success: true, Payer: payer, Transaction: hash, Network: network})
			if err == nil {
				res.Completed++
			}
		case found:
			err = store.Complete(ctx, key, SettleResponse{Success: false, ErrorReason: ReasonTxFailed, Payer: payer, Transaction: hash, Network: network})
			if err == nil {
				res.Failed++
			}
		default:
			err = store.Release(ctx, key)
			if err == nil {
				res.Released++
			}
		}
		if err != nil {
			res.Skipped++
			res.Errs = append(res.Errs, fmt.Errorf("resolve %s: %w", hash, err))
		}
	}
	return res
}
