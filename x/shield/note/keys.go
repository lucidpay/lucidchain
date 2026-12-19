// Package note is the wallet-side cryptography of x/shield: key derivation, shielded addresses and
// note encryption (ML-KEM-768 + AES-256-GCM). It depends only on the standard library and zk, holds
// no chain state, and nothing in it is consensus-critical: the chain treats ciphertexts as opaque
// bytes of a fixed length. A wallet must still check every decrypted note against its commitment.
package note

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"io"

	"github.com/lucidpay/lucidchain/x/shield/zk"
)

const (
	SeedSize = 32

	domSK  = "lucidchain/shield/v1/derive/sk"
	domKEM = "lucidchain/shield/v1/derive/mlkem768"
)

// Keys is everything a wallet needs to receive and spend. Treat it as a secret.
type Keys struct {
	SK  zk.SecretKey               // spending secret: 8 canonical BabyBear elements (~248 bits)
	PK  zk.Digest                  // owner key H_PK(sk), inside every note commitment
	Dec *mlkem.DecapsulationKey768 // note-decryption key
}

func shake(domain string, seed []byte) *sha3.SHAKE {
	h := sha3.NewSHAKE256()
	h.Write([]byte{byte(len(domain))})
	h.Write([]byte(domain))
	h.Write(seed)
	return h
}

// sampleField draws a canonical field element from a byte stream by rejection (no modulo bias).
func sampleField(r io.Reader) (uint32, error) {
	var b [4]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		if x := binary.LittleEndian.Uint32(b[:]) & 0x7fffffff; x < zk.Modulus {
			return x, nil
		}
	}
}

// DeriveKeys derives all wallet keys from one 32-byte seed (itself from a mnemonic or a CSPRNG).
func DeriveKeys(seed []byte) (*Keys, error) {
	if len(seed) != SeedSize {
		return nil, errors.New("note: seed must be 32 bytes")
	}
	var k Keys
	s := shake(domSK, seed)
	for i := range k.SK {
		x, err := sampleField(s)
		if err != nil {
			return nil, err
		}
		k.SK[i] = x
	}
	k.PK = zk.DerivePK(&k.SK)
	kemSeed := make([]byte, mlkem.SeedSize)
	shake(domKEM, seed).Read(kemSeed)
	dk, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		return nil, err
	}
	k.Dec = dk
	return &k, nil
}

// NewSeed returns a fresh random seed.
func NewSeed() ([]byte, error) {
	s := make([]byte, SeedSize)
	_, err := rand.Read(s)
	return s, err
}

// RandomNoteRand returns fresh note randomness (10 canonical elements, ~310 bits).
func RandomNoteRand() (r zk.NoteRand, err error) {
	for i := range r {
		if r[i], err = sampleField(rand.Reader); err != nil {
			return
		}
	}
	return
}

// RandomDigest returns a uniformly random canonical digest, for dummy rho, dummy pk and similar.
func RandomDigest() (d zk.Digest, err error) {
	for i := range d {
		if d[i], err = sampleField(rand.Reader); err != nil {
			return
		}
	}
	return
}

// RandomSecretKey returns a fresh random spending key, for dummy inputs.
func RandomSecretKey() (sk zk.SecretKey, err error) {
	for i := range sk {
		if sk[i], err = sampleField(rand.Reader); err != nil {
			return
		}
	}
	return
}

func digestBytes(d zk.Digest) []byte {
	b := make([]byte, 4*zk.DigestElems)
	for i, x := range d {
		binary.LittleEndian.PutUint32(b[4*i:], x)
	}
	return b
}
