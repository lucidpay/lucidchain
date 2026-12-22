package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

// Each offer is one file, <records>/<paymentId>.json. It moves from open to
// pending (written BEFORE settlement) to served. Served files are the merchant's
// record of what was paid and are never removed; nor are pending ones.
const (
	statusOpen    = "open"
	statusPending = "pending"
	statusServed  = "served"
)

type session struct {
	PaymentID   string                            `json:"paymentId"`
	Status      string                            `json:"status"`
	Offers      []facilitator.PaymentRequirements `json:"offers"`
	Expires     time.Time                         `json:"expires"` // open offers only
	Digest      string                            `json:"digest,omitempty"`
	Method      string                            `json:"method,omitempty"`
	Amount      string                            `json:"amount,omitempty"`
	Payer       string                            `json:"payer,omitempty"`
	Transaction string                            `json:"transaction,omitempty"`
	Disclosure  *facilitator.Disclosure           `json:"disclosure,omitempty"`
	Updated     time.Time                         `json:"updated"`

	busy bool
}

var paymentIDFile = regexp.MustCompile(`^[0-9a-f]{32}\.json$`)

// openStore locks dir against a second server (which could serve a payment
// twice) and loads the unfinished sessions.
func openStore(dir string) (*os.File, map[string]*session, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, nil, fmt.Errorf("%s is in use by another server: %w", dir, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	live := map[string]*session{}
	for _, e := range entries {
		if !paymentIDFile.MatchString(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		var s session
		if err == nil {
			err = json.Unmarshal(raw, &s)
		}
		if err != nil {
			lock.Close()
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		switch {
		case s.Status == statusOpen && time.Now().After(s.Expires):
			_ = os.Remove(path)
		case s.Status == statusOpen || s.Status == statusPending:
			live[s.PaymentID] = &s
		}
		// Served files, and disclosure records from before this format, stay on disk.
	}
	return lock, live, nil
}

// saveSession replaces the session's file durably: all of it or none.
func saveSession(dir string, s *session) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after the rename
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, s.PaymentID+".json")); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
