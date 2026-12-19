package note

import (
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// AddressPrefix marks a shielded address. The first payload byte is the scheme id, so the KEM or the
// note format can change later without ambiguity.
const (
	AddressPrefix  = "lcshield1"
	SchemeMLKEM768 = 1
	addrPayload    = 1 + 4*zk.DigestElems + mlkem.EncapsulationKeySize768
	addrChecksum   = 4
)

// Address is what a sender needs: the owner key and the recipient's ML-KEM encapsulation key.
type Address struct {
	PK  zk.Digest
	Enc *mlkem.EncapsulationKey768
}

func (k *Keys) Address() Address { return Address{PK: k.PK, Enc: k.Dec.EncapsulationKey()} }

func checksum(payload []byte) []byte {
	h := sha256.Sum256(append([]byte(AddressPrefix), payload...))
	return h[:addrChecksum]
}

// String encodes the address as prefix + base64url(payload || checksum).
func (a Address) String() string {
	p := append([]byte{SchemeMLKEM768}, digestBytes(a.PK)...)
	p = append(p, a.Enc.Bytes()...)
	return AddressPrefix + base64.RawURLEncoding.EncodeToString(append(p, checksum(p)...))
}

var ErrBadAddress = errors.New("note: invalid shielded address")

// ParseAddress decodes and fully validates an address: prefix, checksum, scheme, canonical pk and a
// well-formed encapsulation key.
func ParseAddress(s string) (Address, error) {
	rest, ok := strings.CutPrefix(s, AddressPrefix)
	if !ok {
		return Address{}, ErrBadAddress
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(raw) != addrPayload+addrChecksum {
		return Address{}, ErrBadAddress
	}
	p, sum := raw[:addrPayload], raw[addrPayload:]
	if string(sum) != string(checksum(p)) || p[0] != SchemeMLKEM768 {
		return Address{}, ErrBadAddress
	}
	var a Address
	for i := range a.PK {
		a.PK[i] = uint32(p[1+4*i]) | uint32(p[2+4*i])<<8 | uint32(p[3+4*i])<<16 | uint32(p[4+4*i])<<24
	}
	if !zk.IsCanonical(a.PK[:]) {
		return Address{}, ErrBadAddress
	}
	if a.Enc, err = mlkem.NewEncapsulationKey768(p[1+4*zk.DigestElems:]); err != nil {
		return Address{}, ErrBadAddress
	}
	return a, nil
}
