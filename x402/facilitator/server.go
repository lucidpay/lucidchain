package facilitator

import (
	"encoding/json"
	"net/http"
	"sort"
)

// maxBodyBytes bounds a /verify or /settle request. A real ML-DSA-65 payment is
// about 8 KB of JSON; 256 KiB is ~30x that and still well above MaxTxBytes
// once base64-encoded (64 KiB -> ~88 KiB).
const maxBodyBytes = 256 << 10

// Server exposes the facilitator HTTP API: GET /supported, POST /verify,
// POST /settle. Put it behind TLS and authentication of your choice; it holds
// no keys itself (the Broadcaster adapter does).
type Server struct {
	Verifier *Verifier
	Settler  *Settler

	// Who may POST /upload: holders of UploadToken, or of a ticket signed with
	// UploadSecret. Empty values disable that method.
	UploadToken  string
	UploadSecret []byte
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/supported", s.handleSupported)
	mux.HandleFunc("/verify", s.handleVerify)
	mux.HandleFunc("/settle", s.handleSettle)
	if s.Verifier.Blobs != nil {
		mux.HandleFunc("/upload", s.handleUpload)
	}
	return mux
}

func (s *Server) handleSupported(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := s.Verifier.Policy
	types := make([]string, 0, len(p.AllowedKeyTypes))
	for k, ok := range p.AllowedKeyTypes {
		if ok {
			types = append(types, k)
		}
	}
	sort.Strings(types)
	feeMode := "payer"
	if p.SponsorAddr != "" {
		feeMode = "sponsored"
	}
	var kinds []SupportedKind
	for _, flow := range []string{FlowSend, FlowUnshield, FlowShielded} {
		if !s.Verifier.flowAllowed(flow) {
			continue
		}
		transport := TransportInline
		if flow != FlowSend {
			transport = TransportReference
		}
		kinds = append(kinds, SupportedKind{
			X402Version: X402Version, Scheme: SchemeExact, Network: p.Network,
			Extra: RequirementsExtra{Flow: flow, KeyTypes: types, Transports: []string{transport}, FeeMode: feeMode},
		})
	}
	writeJSON(w, http.StatusOK, SupportedResponse{Kinds: kinds, Extensions: []string{}, Signers: map[string][]string{}})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req VerifyRequest
	if !decodeBody(w, r, &req) {
		return
	}
	writeJSON(w, http.StatusOK, s.Verifier.Verify(r.Context(), req))
}

func (s *Server) handleSettle(w http.ResponseWriter, r *http.Request) {
	var req SettleRequest
	if !decodeBody(w, r, &req) {
		return
	}
	writeJSON(w, http.StatusOK, s.Settler.Settle(r.Context(), req))
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
