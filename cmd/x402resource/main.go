// Command x402resource is a small x402 v2 resource server: it sells GET /premium,
// answers 402 with its offers, and has the facilitator verify and settle.
//
// Env: X402_FACILITATOR_TOKEN, and X402_UPLOAD_SECRET to offer "unshield".
// Offers and payments are kept in -records, so they survive a restart. A payment
// whose outcome is unknown is served when the payer retries the same signature.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x402/facilitator"
)

const (
	offerTTL    = facilitator.MaxTicketTTL
	ticketTTL   = 2 * time.Minute
	maxSessions = 10000
)

type config struct {
	Network, Asset, Price, PayTo string
	PublicURL                    string // how payers reach this server
	FacilitatorURL               string // how this server reaches the facilitator
	UploadURL                    string // how payers reach the facilitator's /upload
	Token                        string
	UploadSecret                 []byte // empty: standard "send" offer only
	ShieldedPayTo                string // lcshield1...: adds the "shielded" offer
	Records                      string // directory for offers and payments
}

type server struct {
	cfg      config
	client   *http.Client
	mu       sync.Mutex
	sessions map[string]*session // open and pending only
	lock     *os.File
}

type paymentRequired struct {
	X402Version int                               `json:"x402Version"`
	Error       string                            `json:"error"`
	Resource    facilitator.ResourceInfo          `json:"resource"`
	Accepts     []facilitator.PaymentRequirements `json:"accepts"`
}

func newServer(cfg config) (*server, error) {
	lock, sessions, err := openStore(cfg.Records)
	if err != nil {
		return nil, err
	}
	return &server{cfg: cfg, client: &http.Client{Timeout: 40 * time.Second}, sessions: sessions, lock: lock}, nil
}

// update applies change and saves it. On error the session is left as it was.
func (s *server) update(sess *session, change func(*session)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := *sess
	change(&next)
	next.Updated = time.Now()
	if err := saveSession(s.cfg.Records, &next); err != nil {
		return err
	}
	*sess = next
	return nil
}

func setHeader(w http.ResponseWriter, name string, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set(name, base64.StdEncoding.EncodeToString(b))
}

// challenge answers 402 with fresh offers under a new paymentId.
func (s *server) challenge(w http.ResponseWriter, path, reason string) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	pid := hex.EncodeToString(id[:])
	methods := []string{facilitator.FlowSend}
	if len(s.cfg.UploadSecret) > 0 {
		methods = append(methods, facilitator.FlowUnshield)
		if s.cfg.ShieldedPayTo != "" {
			methods = append(methods, facilitator.FlowShielded)
		}
	}
	var stored, sent []facilitator.PaymentRequirements
	for _, m := range methods {
		o := facilitator.PaymentRequirements{
			Scheme: facilitator.SchemeExact, Network: s.cfg.Network, Amount: s.cfg.Price, Asset: s.cfg.Asset,
			PayTo: s.cfg.PayTo, MaxTimeoutSeconds: 60,
			Extra: facilitator.RequirementsExtra{Flow: m, PaymentID: pid},
		}
		if m == facilitator.FlowShielded {
			o.PayTo = s.cfg.ShieldedPayTo
		}
		stored = append(stored, o)
		if m != facilitator.FlowSend {
			t, err := facilitator.NewUploadTicket(s.cfg.UploadSecret, s.cfg.Network, pid, time.Now().Add(ticketTTL))
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			o.Extra.UploadURL, o.Extra.UploadTicket = s.cfg.UploadURL, t
		}
		sent = append(sent, o)
	}

	s.mu.Lock()
	now := time.Now()
	for k, v := range s.sessions {
		if !v.busy && v.Status == statusOpen && now.After(v.Expires) {
			delete(s.sessions, k)
			_ = os.Remove(filepath.Join(s.cfg.Records, k+".json"))
		}
	}
	var err error
	full := len(s.sessions) >= maxSessions
	if !full {
		sess := &session{PaymentID: pid, Status: statusOpen, Offers: stored, Expires: now.Add(offerTTL), Updated: now}
		if err = saveSession(s.cfg.Records, sess); err == nil {
			s.sessions[pid] = sess
		}
	}
	s.mu.Unlock()
	if full || err != nil {
		if err != nil {
			log.Printf("cannot save offer: %v", err)
		}
		http.Error(w, "busy, retry later", http.StatusServiceUnavailable)
		return
	}
	setHeader(w, "PAYMENT-REQUIRED", paymentRequired{X402Version: facilitator.X402Version, Error: reason,
		Resource: facilitator.ResourceInfo{URL: s.cfg.PublicURL + path, MimeType: "application/json"}, Accepts: sent})
	http.Error(w, reason, http.StatusPaymentRequired)
}

// claim finds the offer a payload accepted and marks its session busy.
func (s *server) claim(a facilitator.PaymentRequirements) (*session, facilitator.PaymentRequirements, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var none facilitator.PaymentRequirements
	sess, ok := s.sessions[a.Extra.PaymentID]
	if !ok || (sess.Status == statusOpen && time.Now().After(sess.Expires)) {
		return nil, none, http.StatusPaymentRequired
	}
	for _, o := range sess.Offers {
		// The client's copy is compared and then dropped: only ours is sent on.
		if o.Extra.Flow == a.Extra.Flow && o.Scheme == a.Scheme && o.Network == a.Network && o.Amount == a.Amount &&
			o.Asset == a.Asset && o.PayTo == a.PayTo && o.MaxTimeoutSeconds == a.MaxTimeoutSeconds {
			if sess.busy {
				return nil, none, http.StatusConflict
			}
			sess.busy = true
			return sess, o, http.StatusOK
		}
	}
	return nil, none, http.StatusPaymentRequired
}

func (s *server) facilitate(ctx context.Context, path string, req facilitator.VerifyRequest, out any) error {
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.FacilitatorURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	if s.cfg.Token != "" {
		r.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	}
	resp, err := s.client.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("facilitator %s: status %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func (s *server) premium(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("PAYMENT-SIGNATURE")
	if header == "" {
		s.challenge(w, r.URL.Path, "PAYMENT-SIGNATURE header is required")
		return
	}
	var pp facilitator.PaymentPayload
	raw, err := base64.StdEncoding.DecodeString(header)
	if err != nil || json.Unmarshal(raw, &pp) != nil || pp.X402Version != facilitator.X402Version {
		http.Error(w, "malformed PAYMENT-SIGNATURE", http.StatusBadRequest)
		return
	}
	sess, offer, code := s.claim(pp.Accepted)
	switch code {
	case http.StatusConflict:
		http.Error(w, "this payment is being processed", code)
		return
	case http.StatusPaymentRequired:
		s.challenge(w, r.URL.Path, "unknown or expired offer")
		return
	}
	defer func() {
		s.mu.Lock()
		sess.busy = false
		s.mu.Unlock()
	}()

	sum := sha256.Sum256([]byte(pp.Payload.Transport + "|" + pp.Payload.Tx + "|" + pp.Payload.Ref))
	digest := hex.EncodeToString(sum[:])
	retrying := sess.Status == statusPending && sess.Digest == digest
	if sess.Status == statusPending && !retrying {
		http.Error(w, "an earlier payment for this offer is unresolved: request a new offer", http.StatusConflict)
		return
	}
	pp.Accepted = offer
	req := facilitator.VerifyRequest{X402Version: facilitator.X402Version, PaymentPayload: pp, PaymentRequirements: offer}
	// Finish even if the payer hangs up: settlement must not be abandoned midway.
	ctx := context.WithoutCancel(r.Context())

	if !retrying { // a retry would fail /verify if the tx has landed, so it goes to /settle
		var v facilitator.VerifyResponse
		if err := s.facilitate(ctx, "/verify", req, &v); err != nil {
			log.Printf("verify: %v", err)
			http.Error(w, "payment service unavailable", http.StatusBadGateway)
			return
		}
		if !v.IsValid {
			s.challenge(w, r.URL.Path, v.InvalidReason)
			return
		}
	}

	// The work is done before settling, and only sent after it.
	content := map[string]string{"data": "premium content"}

	// Write ahead: from here the money can move, so a crash must leave a trace
	// (and, for "shielded", the disclosure the merchant needs to spend).
	if err := s.update(sess, func(n *session) {
		n.Status, n.Digest, n.Method, n.Amount = statusPending, digest, offer.Extra.Flow, offer.Amount
		n.Disclosure = pp.Payload.Disclosure
	}); err != nil {
		log.Printf("cannot save payment: %v", err)
		http.Error(w, "payment service unavailable", http.StatusServiceUnavailable)
		return
	}

	var res facilitator.SettleResponse
	if err := s.facilitate(ctx, "/settle", req, &res); err != nil {
		log.Printf("settle outcome unknown for %s: %v", offer.Extra.PaymentID, err)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "payment outcome unknown: retry with the same PAYMENT-SIGNATURE", http.StatusBadGateway)
		return
	}
	// Paid by an earlier attempt that we never served. The facilitator only names
	// the transaction here after matching it to these requirements.
	if retrying && res.ErrorReason == facilitator.ReasonAlreadySettled && res.Transaction != "" {
		res.Success, res.ErrorReason = true, ""
	}
	setHeader(w, "PAYMENT-RESPONSE", res)

	if res.Success && (!res.Duplicate || retrying) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(content)
		if err == nil {
			err = http.NewResponseController(w).Flush()
		}
		if err != nil || r.Context().Err() != nil {
			return // not delivered: stays pending, so a retry gets the content
		}
		if err := s.update(sess, func(n *session) {
			n.Status, n.Transaction, n.Payer = statusServed, res.Transaction, res.Payer
		}); err != nil {
			log.Printf("served %s but could not record it: %v", offer.Extra.PaymentID, err)
			return
		}
		s.mu.Lock()
		delete(s.sessions, offer.Extra.PaymentID) // a replay now finds no offer
		s.mu.Unlock()
		return
	}

	switch res.ErrorReason {
	case facilitator.ReasonConfirmTimeout, facilitator.ReasonTxLookupUnavailable, facilitator.ReasonSettlementInProgress,
		facilitator.ReasonBroadcastFailed, facilitator.ReasonInternal:
		w.Header().Set("Retry-After", "5") // may still land: stay pending
	case facilitator.ReasonAlreadySettled: // on chain, outcome unknown to us: stay pending
	default:
		if err := s.update(sess, func(n *session) {
			n.Status, n.Digest, n.Disclosure, n.Expires = statusOpen, "", nil, time.Now().Add(offerTTL)
		}); err != nil {
			log.Printf("cannot reopen %s: %v", offer.Extra.PaymentID, err)
		}
	}
	http.Error(w, "payment not settled: "+res.ErrorReason, http.StatusPaymentRequired)
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /premium", s.premium)
	return mux
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8403", "listen address")
	var c config
	flag.StringVar(&c.PayTo, "pay-to", "", "merchant address (required)")
	flag.StringVar(&c.Price, "price", "1000", "price in base units (uxlcd)")
	flag.StringVar(&c.Asset, "asset", "uxlcd", "base denom")
	flag.StringVar(&c.Network, "network", "cosmos:my-testnet-1", "CAIP-2 network")
	flag.StringVar(&c.PublicURL, "public-url", "http://localhost:8403", "this server, as payers see it")
	flag.StringVar(&c.FacilitatorURL, "facilitator", "http://localhost:8402", "facilitator base URL")
	flag.StringVar(&c.UploadURL, "upload-url", "http://localhost:8402/upload", "facilitator upload URL, as payers see it")
	flag.StringVar(&c.ShieldedPayTo, "pay-to-shielded", "", "merchant lcshield1... address; enables the shielded offer")
	flag.StringVar(&c.Records, "records", "x402-records", "directory for offers and payments")
	flag.Parse()
	c.Token = os.Getenv("X402_FACILITATOR_TOKEN")
	if s := os.Getenv("X402_UPLOAD_SECRET"); s != "" {
		if len(s) < facilitator.MinUploadSecretBytes {
			return errors.New("X402_UPLOAD_SECRET is too short")
		}
		c.UploadSecret = []byte(s)
	}
	if c.PayTo == "" {
		return errors.New("-pay-to is required")
	}
	if c.ShieldedPayTo != "" {
		if _, err := note.ParseAddress(c.ShieldedPayTo); err != nil {
			return fmt.Errorf("-pay-to-shielded: %w", err)
		}
		if len(c.UploadSecret) == 0 {
			return errors.New("-pay-to-shielded needs X402_UPLOAD_SECRET")
		}
	}
	app, err := newServer(c)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *listen, Handler: app.handler(), MaxHeaderBytes: 64 << 10,
		ReadTimeout: 10 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second}
	log.Printf("selling /premium for %s%s on %s", c.Price, c.Asset, *listen)
	return srv.ListenAndServe()
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
