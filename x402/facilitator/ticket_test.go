package facilitator

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef")

func TestUploadTickets(t *testing.T) {
	_, _, v := unshieldFixture() // the fake parser gives every tx memo "x402:pay-1"
	v.Blobs.Now = func() time.Time { return t0 }
	h := (&Server{Verifier: v, UploadSecret: testSecret}).Handler()
	post := func(auth, body string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body))
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		h.ServeHTTP(w, r)
		return w.Code
	}
	mint := func(secret []byte, network, pid string, ttl time.Duration) string {
		s, err := NewUploadTicket(secret, network, pid, t0.Add(ttl))
		if err != nil {
			t.Fatal(err)
		}
		return "Ticket " + s
	}
	const net, one, two = "cosmos:test-1", `{"tx":"b25l"}`, `{"tx":"dHdv"}`
	good := mint(testSecret, net, "pay-1", time.Minute)
	for name, auth := range map[string]string{
		"none":          "",
		"empty token":   "Bearer ",
		"wrong secret":  mint([]byte(strings.Repeat("z", 32)), net, "pay-1", time.Minute),
		"other network": mint(testSecret, "cosmos:other", "pay-1", time.Minute),
		"expired":       mint(testSecret, net, "pay-1", -time.Second),
		"too long":      mint(testSecret, net, "pay-1", time.Hour),
		"tampered":      good + "x",
	} {
		if got := post(auth, one); got != http.StatusUnauthorized {
			t.Errorf("%s: got %d", name, got)
		}
	}
	if got := post(mint(testSecret, net, "pay-2", time.Minute), one); got != http.StatusBadRequest {
		t.Errorf("memo for another paymentId: got %d", got)
	}
	for i, c := range []struct {
		body string
		want int
	}{{one, 200}, {two, 409}, {one, 200}, {one, 429}} {
		if got := post(good, c.body); got != c.want {
			t.Errorf("upload %d: got %d, want %d", i, got, c.want)
		}
	}
}

// The e2e script signs tickets with openssl; it must agree with Go.
func TestTicketMatchesShell(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	script := `b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
MAC=$(printf 'x402-upload-v1\n%s\n%s\n%s' cosmos:test-1 e2e-1 "$1" | openssl dgst -sha256 -hmac "$2" -binary | b64url)
printf %s "$(printf %s e2e-1 | b64url).$1.$MAC"`
	out, err := exec.Command("bash", "-c", script, "x", "1800000000", string(testSecret)).Output()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := NewUploadTicket(testSecret, "cosmos:test-1", "e2e-1", time.Unix(1800000000, 0))
	if string(out) != want {
		t.Fatalf("shell %s, go %s", out, want)
	}
}
