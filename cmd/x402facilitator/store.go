package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no CGO); registers "sqlite"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

// openStore opens the payment store named by spec:
//
//	memory            in-process, lost on restart (tests / single-shot use only)
//	sqlite:/path/db   durable SQLite file (WAL, synchronous=FULL)
//
// For PostgreSQL, import a driver here (e.g. _ "github.com/jackc/pgx/v5/stdlib",
// driver name "pgx"), add a "postgres://" case that calls
// sql.Open("pgx", spec) with facilitator.DialectPostgres, and keep the rest.
//
// The returned *SQLStore is nil for the memory store; callers use it to run the
// reconciler. close must be called on shutdown.
func openStore(ctx context.Context, spec string) (facilitator.PaymentStore, *facilitator.SQLStore, func(), error) {
	noop := func() {}
	switch {
	case spec == "" || spec == "memory":
		return facilitator.NewMemoryStore(), nil, noop, nil

	case strings.HasPrefix(spec, "sqlite:"):
		path := strings.TrimPrefix(spec, "sqlite:")
		if path == "" {
			return nil, nil, noop, fmt.Errorf("-store sqlite: needs a file path, e.g. sqlite:/var/lib/x402/payments.db")
		}
		dsn := "file:" + path +
			"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)"
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			return nil, nil, noop, fmt.Errorf("open sqlite store: %w", err)
		}
		db.SetMaxOpenConns(1) // serialise writers: avoids "database is locked"
		st := facilitator.NewSQLStore(db, facilitator.DialectSQLite)
		if err := st.Migrate(ctx); err != nil {
			_ = db.Close()
			return nil, nil, noop, err
		}
		return st, st, func() { _ = db.Close() }, nil
	}
	return nil, nil, noop, fmt.Errorf("unknown -store %q (use memory or sqlite:/path/to/file.db)", spec)
}
