package facilitator

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// MaxRefTxBytes caps an uploaded tx. A shielded tx carries a proof of up to 512 KiB.
const MaxRefTxBytes = 600 << 10

const (
	maxUploadBody = 900 << 10 // base64 of MaxRefTxBytes plus JSON
	blobTTL       = 15 * time.Minute
	maxBlobBytes  = 64 << 20 // total held in memory
	uploadBurst   = 10       // then one upload per second
)

type blob struct {
	raw     []byte
	expires time.Time
}

// BlobStore holds uploaded txs in memory, keyed by the hex SHA-256 of their bytes.
// After a restart or expiry the client uploads again and gets the same ref.
type BlobStore struct {
	mu     sync.Mutex
	blobs  map[string]blob
	size   int
	tokens float64
	last   time.Time
	Now    func() time.Time
}

func NewBlobStore() *BlobStore {
	return &BlobStore{blobs: map[string]blob{}, tokens: uploadBurst}
}

func (b *BlobStore) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *BlobStore) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if !b.last.IsZero() {
		b.tokens = min(uploadBurst, b.tokens+now.Sub(b.last).Seconds())
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Put stores raw and returns its ref. It reports false when the store is full.
func (b *BlobStore) Put(raw []byte) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for k, v := range b.blobs {
		if !now.Before(v.expires) {
			b.size -= len(v.raw)
			delete(b.blobs, k)
		}
	}
	ref := hex.EncodeToString(hashBytes(raw))
	if _, ok := b.blobs[ref]; !ok {
		if b.size+len(raw) > maxBlobBytes {
			return "", false
		}
		b.size += len(raw)
	}
	b.blobs[ref] = blob{raw: append([]byte(nil), raw...), expires: now.Add(blobTTL)}
	return ref, true
}

// Get returns the tx for a ref, if it has not expired.
func (b *BlobStore) Get(ref string) ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.blobs[ref]
	if !ok || !b.now().Before(v.expires) {
		return nil, false
	}
	return v.raw, true
}

// handleUpload is POST /upload {"tx": "<base64 TxRaw>"} -> {"ref": "..."}.
// The caller MUST put it behind authentication.
func (b *BlobStore) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !b.allow() {
		http.Error(w, "too many uploads", http.StatusTooManyRequests)
		return
	}
	var req struct {
		Tx []byte `json:"tx"` // encoding/json decodes base64
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBody)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Tx) == 0 || len(req.Tx) > MaxRefTxBytes {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ref, ok := b.Put(req.Tx)
	if !ok {
		http.Error(w, "upload store is full", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ref": ref})
}
