// Command x402resource is a small x402 v2 resource server: it sells GET /premium,
// answers 402 with its offers, and has the facilitator verify and settle.
//
// Env: X402_FACILITATOR_TOKEN, and X402_UPLOAD_SECRET to offer "unshield".
// State is in memory: a restart forgets open offers and unresolved payments.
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
	"sync"
	"time"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

const (
	offerTTL    = facilitator.MaxTicketTTL
	ticketTTL   = 2 * time.Minute
	pendingTTL  = 15 * time.Minute // kept while a settlement outcome is unknown
	maxSessions = 10000
)

type config struct {
	Network, Asset, Price, PayTo string
	PublicURL                    string // how payers reach this server
	FacilitatorURL               string // how this server reaches the facilitator
	UploadURL                    string // how payers reach the facilitator's /upload
	Token                        string
	UploadSecret                 []byte // empty: no "unshield" offer
}

// session is one challenge: one paymentId, served at most once.
type session struct {
	offers  []facilitator.PaymentRequirements
	expires time.Time
	busy    bool
	pending string // digest of a payment whose outcome is unknown
}

type server struct {
	cfg      config
	client   *http.Client
	mu       sync.Mutex
	sessions map[string]*session
}

type paymentRequired struct {
	X402Version int                               `json:"x402Version"`
	Error       string                            `json:"error"`
	Resource    facilitator.ResourceInfo          `json:"resource"`
	Accepts     []facilitator.PaymentRequirements `json:"accepts"`
}

func newServer(cfg config) *server {
	return &server{cfg: cfg, client: &http.Client{Timeout: 40 * time.Second}, sessions: map[string]*session{}}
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
	}
	var stored, sent []facilitator.PaymentRequirements
	for _, m := range methods {
		o := facilitator.PaymentRequirements{
			Scheme: facilitator.SchemeExact, Network: s.cfg.Network, Amount: s.cfg.Price, Asset: s.cfg.Asset,
			PayTo: s.cfg.PayTo, MaxTimeoutSeconds: 60,
			Extra: facilitator.RequirementsExtra{Flow: m, PaymentID: pid},
		}
		stored = append(stored, o)
		if m == facilitator.FlowUnshield {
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
		if !v.busy && now.After(v.expires) {
			delete(s.sessions, k)
		}
	}
	full := len(s.sessions) >= maxSessions
	if !full {
		s.sessions[pid] = &session{offers: stored, expires: now.Add(offerTTL)}
	}
	s.mu.Unlock()
	if full {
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
	if !ok || time.Now().After(sess.expires) {
		return nil, none, http.StatusPaymentRequired
	}
	for _, o := range sess.offers {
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
	if sess.pending != "" && sess.pending != digest {
		http.Error(w, "an earlier payment for this offer is unresolved", http.StatusConflict)
		return
	}
	pp.Accepted = offer
	req := facilitator.VerifyRequest{X402Version: facilitator.X402Version, PaymentPayload: pp, PaymentRequirements: offer}
	// Finish even if the payer hangs up: settlement must not be abandoned midway.
	ctx := context.WithoutCancel(r.Context())
	retrying := sess.pending == digest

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

	keep := func() {
		s.mu.Lock()
		sess.pending, sess.expires = digest, time.Now().Add(pendingTTL)
		s.mu.Unlock()
		w.Header().Set("Retry-After", "5")
	}
	var res facilitator.SettleResponse
	if err := s.facilitate(ctx, "/settle", req, &res); err != nil {
		log.Printf("settle outcome unknown for %s: %v", offer.Extra.PaymentID, err)
		keep()
		http.Error(w, "payment outcome unknown: retry with the same PAYMENT-SIGNATURE", http.StatusBadGateway)
		return
	}
	// Paid by an earlier attempt that we never served. The facilitator only names
	// the transaction here after matching it to these requirements.
	paidEarlier := retrying && res.ErrorReason == facilitator.ReasonAlreadySettled && res.Transaction != ""
	if paidEarlier {
		res.Success, res.ErrorReason = true, ""
	}
	setHeader(w, "PAYMENT-RESPONSE", res)
	if res.Success && (!res.Duplicate || retrying) {
		s.mu.Lock()
		delete(s.sessions, offer.Extra.PaymentID)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(content)
		return
	}
	switch res.ErrorReason {
	case facilitator.ReasonConfirmTimeout, facilitator.ReasonTxLookupUnavailable, facilitator.ReasonSettlementInProgress:
		keep()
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
	srv := &http.Server{Addr: *listen, Handler: newServer(c).handler(), MaxHeaderBytes: 64 << 10,
		ReadTimeout: 10 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second}
	log.Printf("selling /premium for %s%s on %s", c.Price, c.Asset, *listen)
	return srv.ListenAndServe()
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
