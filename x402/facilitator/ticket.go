package facilitator

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// An upload ticket lets a payer upload ONE signed tx for ONE paymentId without
// holding the API token. The resource server mints it with a secret it shares
// with the facilitator:
//
//	b64url(paymentId) "." expiryUnix "." b64url(HMAC-SHA256(secret,
//	    "x402-upload-v1\n" network "\n" paymentId "\n" expiryUnix))
const (
	// MinUploadSecretBytes is the shortest shared secret accepted.
	MinUploadSecretBytes = 32
	// MaxTicketTTL bounds how far ahead a ticket may expire.
	MaxTicketTTL = 5 * time.Minute

	maxPaymentIDBytes = 128
	ticketScheme      = "Ticket " // Authorization: Ticket <ticket>
)

var errBadTicket = errors.New("x402: invalid upload ticket")

func ticketMAC(secret []byte, network, paymentID, expiry string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("x402-upload-v1\n" + network + "\n" + paymentID + "\n" + expiry))
	return m.Sum(nil)
}

// NewUploadTicket is for the resource server.
func NewUploadTicket(secret []byte, network, paymentID string, expires time.Time) (string, error) {
	if len(secret) < MinUploadSecretBytes || paymentID == "" || len(paymentID) > maxPaymentIDBytes ||
		strings.Contains(paymentID, "\n") {
		return "", errors.New("x402: need a 32-byte secret and a paymentId of 1-128 bytes without newlines")
	}
	exp := strconv.FormatInt(expires.Unix(), 10)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(paymentID)) + "." + exp + "." + enc(ticketMAC(secret, network, paymentID, exp)), nil
}

// checkUploadTicket returns the paymentId of a genuine, unexpired ticket.
func checkUploadTicket(secret []byte, network, ticket string, now time.Time) (string, error) {
	parts := strings.Split(ticket, ".")
	if len(secret) < MinUploadSecretBytes || len(parts) != 3 {
		return "", errBadTicket
	}
	pid, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	exp, err2 := strconv.ParseInt(parts[1], 10, 64)
	mac, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(pid) == 0 || len(pid) > maxPaymentIDBytes ||
		!hmac.Equal(mac, ticketMAC(secret, network, string(pid), parts[1])) {
		return "", errBadTicket
	}
	if t := time.Unix(exp, 0); !now.Before(t) || t.After(now.Add(MaxTicketTTL)) {
		return "", errBadTicket
	}
	return string(pid), nil
}
