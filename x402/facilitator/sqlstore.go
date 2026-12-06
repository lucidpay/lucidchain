package facilitator

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Dialect selects the SQL placeholder style. The statements themselves are
// portable (INSERT ... ON CONFLICT DO NOTHING works on SQLite >= 3.24 and
// PostgreSQL >= 9.5).
type Dialect int

const (
	DialectSQLite   Dialect = iota // "?" placeholders
	DialectPostgres                // "$1, $2, ..." placeholders
)

const (
	stateClaimed = "claimed"
	stateDone    = "done"
)

// ErrClaimMissing is returned by Complete when no claim exists for the key.
var ErrClaimMissing = errors.New("x402: no claim to complete")

// SQLStore is a durable PaymentStore: claims and outcomes survive restarts.
// The caller opens the *sql.DB (and imports the driver); this package stays
// driver-free.
//
// Atomicity: Claim is a single INSERT ... ON CONFLICT DO NOTHING, so exactly
// one concurrent caller (across goroutines AND processes sharing the database)
// wins a key.
//
// Claims left in the "claimed" state by a crash are resolved by Reconcile
// (reconcile.go), using StaleClaims below.
type SQLStore struct {
	db      *sql.DB
	dialect Dialect
	Now     func() time.Time // injectable clock; defaults to time.Now
}

func NewSQLStore(db *sql.DB, d Dialect) *SQLStore { return &SQLStore{db: db, dialect: d} }

func (s *SQLStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// q rewrites "?" placeholders to $1..$n for PostgreSQL.
func (s *SQLStore) q(query string) string {
	if s.dialect != DialectPostgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Migrate creates the table and index if they do not exist.
func (s *SQLStore) Migrate(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS x402_payments (
			payment_key TEXT PRIMARY KEY,
			state       TEXT NOT NULL,
			response    TEXT NOT NULL DEFAULT '',
			created_at  BIGINT NOT NULL,
			updated_at  BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS x402_payments_state_created ON x402_payments (state, created_at)`,
	}
	for _, st := range stmts {
		if _, err := s.db.ExecContext(ctx, st); err != nil {
			return fmt.Errorf("x402 store migrate: %w", err)
		}
	}
	return nil
}

// Claim atomically reserves key. If it was already claimed, claimed is false and
// rec holds the existing record (Done is false while the claim is in flight).
func (s *SQLStore) Claim(ctx context.Context, key string) (SettleRecord, bool, error) {
	now := s.now().Unix()
	for attempt := 0; attempt < 3; attempt++ {
		res, err := s.db.ExecContext(ctx, s.q(
			`INSERT INTO x402_payments (payment_key, state, response, created_at, updated_at)
			 VALUES (?, 'claimed', '', ?, ?) ON CONFLICT (payment_key) DO NOTHING`), key, now, now)
		if err != nil {
			return SettleRecord{}, false, fmt.Errorf("x402 claim insert: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return SettleRecord{}, false, fmt.Errorf("x402 claim rows: %w", err)
		}
		if n == 1 {
			return SettleRecord{}, true, nil
		}

		var state, resp string
		err = s.db.QueryRowContext(ctx, s.q(
			`SELECT state, response FROM x402_payments WHERE payment_key = ?`), key).Scan(&state, &resp)
		if errors.Is(err, sql.ErrNoRows) {
			continue // released between our INSERT and SELECT: try to claim again
		}
		if err != nil {
			return SettleRecord{}, false, fmt.Errorf("x402 claim select: %w", err)
		}
		if state != stateDone {
			return SettleRecord{}, false, nil
		}
		var r SettleResponse
		if err := json.Unmarshal([]byte(resp), &r); err != nil {
			return SettleRecord{}, false, fmt.Errorf("x402 stored response is corrupt: %w", err)
		}
		return SettleRecord{Done: true, Response: r}, false, nil
	}
	return SettleRecord{}, false, errors.New("x402 claim: too much contention, retry")
}

// Complete records the final outcome for a claimed key.
func (s *SQLStore) Complete(ctx context.Context, key string, resp SettleResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, s.q(
		`UPDATE x402_payments SET state = 'done', response = ?, updated_at = ? WHERE payment_key = ?`),
		string(b), s.now().Unix(), key)
	if err != nil {
		return fmt.Errorf("x402 complete: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrClaimMissing
	}
	return nil
}

// Release frees an unfinished claim after a failure that is safe to retry. A
// completed record is never deleted.
func (s *SQLStore) Release(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, s.q(
		`DELETE FROM x402_payments WHERE payment_key = ? AND state = 'claimed'`), key)
	if err != nil {
		return fmt.Errorf("x402 release: %w", err)
	}
	return nil
}

// TakeOver atomically re-owns an unfinished claim created at or before olderThan,
// refreshing its age so no one else can take it too. It implements ClaimTaker.
func (s *SQLStore) TakeOver(ctx context.Context, key string, olderThan time.Time) (bool, error) {
	now := s.now().Unix()
	res, err := s.db.ExecContext(ctx, s.q(
		`UPDATE x402_payments SET created_at = ?, updated_at = ?
		 WHERE payment_key = ? AND state = 'claimed' AND created_at <= ?`),
		now, now, key, olderThan.Unix())
	if err != nil {
		return false, fmt.Errorf("x402 take over: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// StaleClaims lists unfinished claims created at or before olderThan, oldest first.
func (s *SQLStore) StaleClaims(ctx context.Context, olderThan time.Time, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.q(
		`SELECT payment_key FROM x402_payments
		 WHERE state = 'claimed' AND created_at <= ? ORDER BY created_at LIMIT ?`),
		olderThan.Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("x402 stale claims: %w", err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}
