// Command x402facilitator runs the x402 facilitator HTTP service for the chain.
//
// It is a separate process from lucidchaind: it talks to a node over gRPC and
// never links into the chain binary. Run it next to a dedicated node.
//
//	x402facilitator -config x402-facilitator.json -bech32-prefix cosmos
//	x402facilitator -config x402-facilitator.json -check-config
//
// The chain-id is taken from the configured network ("cosmos:<chain-id>") and
// is what every payer signature is verified against.
//
// The binary refuses to start while adapters.Implemented is false (unless
// -allow-stubs is given);
package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lucidpay/lucidchain/x402/adapters"
	"github.com/lucidpay/lucidchain/x402/facilitator"
)

const (
	tokenEnv      = "X402_FACILITATOR_TOKEN"
	secretEnv     = "X402_UPLOAD_SECRET" // shared with resource servers to sign upload tickets
	networkPrefix = "cosmos:"            // CAIP-2 namespace
)

// standardModuleAccounts are well-known SDK module account names. Add
// chain-specific ones (ICA, key-rotation pool, ...) with -module-accounts. The
// adapter also checks the on-chain account type, so this list is a second layer.
var standardModuleAccounts = []string{
	"fee_collector", "distribution", "mint", "gov", "transfer",
	"bonded_tokens_pool", "not_bonded_tokens_pool",
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "x402facilitator:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logOut io.Writer) error {
	fs := flag.NewFlagSet("x402facilitator", flag.ContinueOnError)
	fs.SetOutput(logOut)
	configPath := fs.String("config", "", "path to the JSON config file (required)")
	checkOnly := fs.Bool("check-config", false, "validate the config and exit")
	allowStubs := fs.Bool("allow-stubs", false, "start even though adapters.Implemented is false (wiring tests only)")
	bech32Prefix := fs.String("bech32-prefix", "", "account address bech32 prefix of the chain, e.g. cosmos (required to start)")
	extraModules := fs.String("module-accounts", "", "comma-separated extra module account names to refuse as payTo")
	storeSpec := fs.String("store", "memory", "payment store: memory | sqlite:/path/to/x402.db (use sqlite in production)")
	allowDup := fs.Bool("allow-duplicate-settle", false, "answer a repeated /settle of an already-settled payment with the original success (flagged duplicate:true) instead of already_settled; only for resource servers that retry /settle and remember served paymentIds")
	staleAfter := fs.Duration("stale-after", 15*time.Minute, "age after which an unfinished settlement claim is reconciled (must exceed the tx expiry window plus the confirm timeout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("-config is required")
	}
	log := slog.New(slog.NewTextHandler(logOut, nil))

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		return err
	}
	token := os.Getenv(tokenEnv)
	res, warnings, err := cfg.Resolve(token)
	for _, w := range warnings {
		log.Warn(w)
	}
	if err != nil {
		return fmt.Errorf("invalid config:\n%w", err)
	}
	if secret := os.Getenv(secretEnv); secret != "" {
		if len(secret) < facilitator.MinUploadSecretBytes || secret == token {
			return fmt.Errorf("%s must be at least %d characters and differ from %s", secretEnv, facilitator.MinUploadSecretBytes, tokenEnv)
		}
		res.UploadSecret = []byte(secret)
	}
	if *checkOnly {
		log.Info("config OK", "network", res.Network, "asset", res.Asset, "listen", res.ListenAddr)
		return nil
	}

	if *bech32Prefix == "" {
		return errors.New("-bech32-prefix is required")
	}
	chainID, ok := strings.CutPrefix(res.Network, networkPrefix)
	if !ok || chainID == "" {
		return fmt.Errorf("network %q must be CAIP-2 %q<chain-id>", res.Network, networkPrefix)
	}

	if !adapters.Implemented {
		if !*allowStubs {
			return errors.New("adapters.Implemented=false: run the adapter tests, try real payments on your chain, then set it to true (or use -allow-stubs for wiring tests only)")
		}
		log.Warn("adapters.Implemented=false: adapters are not yet validated against real transactions")
	}
	modules := append(append([]string(nil), standardModuleAccounts...), splitList(*extraModules)...)
	set, err := newAdapters(res, *bech32Prefix, chainID, modules)
	if err != nil {
		return err
	}
	defer set.Close()
	set.logf = func(format string, args ...any) { log.Warn(fmt.Sprintf(format, args...)) }

	// Settlement is confirmed by looking the tx up by hash, which a node with
	// [tx_index] indexer = "null" cannot do: every payment would end as a timeout
	// even when it landed. Refuse to run against such a node.
	pctx, cancelProbe := context.WithTimeout(ctx, 10*time.Second)
	probeErr := set.broadcaster.CheckTxLookup(pctx)
	cancelProbe()
	switch {
	case errors.Is(probeErr, facilitator.ErrTxIndexingDisabled):
		return fmt.Errorf("the node at %s has transaction indexing disabled ([tx_index] indexer = \"null\"), so settlements cannot be confirmed: set indexer = \"kv\" in the node's config.toml and restart it", res.GRPCAddr)
	case probeErr != nil:
		log.Warn("could not verify that the node can look up transactions (is it reachable?)", "err", probeErr)
	}

	store, sqlStore, closeStore, err := openStore(ctx, *storeSpec)
	if err != nil {
		return err
	}
	defer closeStore()
	set.store = store
	set.allowDuplicates = *allowDup
	if sqlStore == nil {
		log.Warn("using in-memory payment store: settlement claims are lost on restart; use -store sqlite:/path/to/x402.db in production")
	} else {
		if floor := res.MaxWindow + res.ConfirmTimeout; *staleAfter <= floor {
			return fmt.Errorf("-stale-after %s must exceed the expiry window plus confirm timeout (%s)", *staleAfter, floor)
		}
		log.Info("durable payment store", "store", *storeSpec, "stale_after", staleAfter.String())
		rctx, cancelRec := context.WithCancel(ctx)
		recDone := make(chan struct{})
		go func() {
			defer close(recDone)
			reconcileLoop(rctx, log, sqlStore, set.broadcaster, *staleAfter, time.Minute)
		}()
		defer func() { cancelRec(); <-recDone }() // runs before closeStore
	}

	srv := &http.Server{
		Addr:              res.ListenAddr,
		Handler:           buildHandler(res, token, set),
		ReadHeaderTimeout: 5 * time.Second,
		// Callers send a bearer token, not the payment header (the resource
		// server decodes that and posts JSON), so small headers are plenty.
		MaxHeaderBytes: 16 << 10,
		ReadTimeout:    10 * time.Second,
		// Settle waits for block confirmation, so the write timeout must cover it.
		WriteTimeout: res.ConfirmTimeout + 10*time.Second,
		IdleTimeout:  60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", res.ListenAddr, "network", res.Network)
		if res.TLSCertFile != "" {
			errCh <- srv.ListenAndServeTLS(res.TLSCertFile, res.TLSKeyFile)
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), res.ConfirmTimeout+10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// adapterSet holds the SDK/node adapters and their gRPC connections.
type adapterSet struct {
	parser      *adapters.SDKTxParser
	verifier    *adapters.SDKSignatureVerifier
	chain       *adapters.GRPCChain
	broadcaster *adapters.NodeBroadcaster
	store       facilitator.PaymentStore // nil means an in-memory store

	allowDuplicates bool // default false: a repeated /settle is refused (already_settled)
	logf            func(format string, args ...any)
}

func newAdapters(res Resolved, bech32Prefix, chainID string, moduleNames []string) (*adapterSet, error) {
	enc, err := newEncoding(bech32Prefix)
	if err != nil {
		return nil, err
	}
	s := &adapterSet{parser: adapters.NewSDKTxParser(enc.TxConfig, enc.AddrCodec)}
	if s.verifier, err = adapters.NewSDKSignatureVerifier(enc.TxConfig, enc.Registry, enc.AddrCodec, res.GRPCAddr, chainID); err != nil {
		return nil, fmt.Errorf("signature verifier: %w", err)
	}
	if s.chain, err = adapters.NewGRPCChain(res.GRPCAddr, enc.Registry, enc.AddrCodec, moduleNames); err != nil {
		s.Close()
		return nil, fmt.Errorf("chain reader: %w", err)
	}
	if s.broadcaster, err = adapters.NewNodeBroadcaster(res.GRPCAddr); err != nil {
		s.Close()
		return nil, fmt.Errorf("broadcaster: %w", err)
	}
	return s, nil
}

// reconcileLoop resolves settlement claims left unfinished by a crash or a
// confirmation timeout. It runs once at startup, then every `every`.
func reconcileLoop(ctx context.Context, log *slog.Logger, st *facilitator.SQLStore, b facilitator.Broadcaster, staleAfter, every time.Duration) {
	pass := func() {
		r := facilitator.Reconcile(ctx, st, b, staleAfter, time.Now())
		if r.Completed+r.Failed+r.Released+r.Skipped > 0 {
			log.Info("reconciled stale settlement claims",
				"completed", r.Completed, "tx_failed", r.Failed, "released", r.Released, "skipped", r.Skipped)
		}
		for _, e := range r.Errs {
			log.Warn("reconcile", "err", e)
		}
	}
	pass()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pass()
		}
	}
}

// Close releases every gRPC connection that was opened.
func (s *adapterSet) Close() {
	if s.verifier != nil {
		_ = s.verifier.Close()
	}
	if s.chain != nil {
		_ = s.chain.Close()
	}
	if s.broadcaster != nil {
		_ = s.broadcaster.Close()
	}
}

// buildHandler wires the adapters into the facilitator and adds /healthz and
// bearer-token auth in front of /verify and /settle.
func buildHandler(res Resolved, token string, set *adapterSet) http.Handler {
	verifier := &facilitator.Verifier{
		Policy: facilitator.Policy{
			Network:         res.Network,
			Asset:           res.Asset,
			AllowedKeyTypes: res.AllowedKeyTypes,
			MinRemaining:    res.MinRemaining,
			MaxWindow:       res.MaxWindow,
			MemoPrefix:      res.MemoPrefix,
			MinFeeBalance:   res.MinFeeReserve,
			Flows:           res.Flows,
			ShieldAssetID:   res.ShieldAssetID,
			// SponsorAddr stays empty: sponsored fee mode is not implemented.
		},
		Parser: set.parser,
		Sig:    set.verifier,
		Chain:  set.chain,
		// Refuse payments whose tx is already on chain (Simulate cannot tell).
		Lookup: set.broadcaster,
	}
	if res.Flows[facilitator.FlowUnshield] || res.Flows[facilitator.FlowShielded] {
		verifier.Blobs = facilitator.NewBlobStore() // /upload, behind the bearer token
	}
	settler := buildSettler(res, set, verifier)
	api := (&facilitator.Server{Verifier: verifier, Settler: settler,
		UploadToken: token, UploadSecret: res.UploadSecret}).Handler()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	// /readyz: ready only if the node can look transactions up (needed to confirm
	// settlements). Public like /healthz; it reveals no detail.
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		rctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := set.broadcaster.CheckTxLookup(rctx); err != nil {
			http.Error(w, "not ready: transaction lookup unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/", requireToken(token, api))
	return mux
}

// buildSettler wires the settler. A repeated /settle of an already-settled
// payment is refused unless -allow-duplicate-settle was given.
func buildSettler(res Resolved, set *adapterSet, verifier *facilitator.Verifier) *facilitator.Settler {
	store := set.store
	if store == nil {
		store = facilitator.NewMemoryStore()
	}
	return &facilitator.Settler{
		Verifier:       verifier,
		Broadcaster:    set.broadcaster,
		Store:          store,
		PollInterval:   res.PollInterval,
		ConfirmTimeout: res.ConfirmTimeout,

		RejectDuplicates: !set.allowDuplicates,
		Logf:             set.logf,
	}
}

// requireToken protects every route when a token is set, except GET /supported
// and /upload, which checks the token or an upload ticket itself.
func requireToken(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/supported" && r.URL.Path != "/upload" {
			h := r.Header.Get("Authorization")
			got, ok := strings.CutPrefix(h, "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
