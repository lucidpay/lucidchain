// Package wallet builds shielded deposits (via the Rust prover) and finds a wallet's notes in chain
// events. Standard library plus zk and note only: no Cosmos SDK, so it is easy to test and audit.
package wallet

import (
	"errors"
	"strings"
)

const b32charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func b32polymod(v []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	c := uint32(1)
	for _, x := range v {
		b := c >> 25
		c = (c&0x1ffffff)<<5 ^ uint32(x)
		for i := 0; i < 5; i++ {
			if (b>>i)&1 == 1 {
				c ^= gen[i]
			}
		}
	}
	return c
}

// DecodeBech32 decodes a BIP-173 bech32 string (not bech32m), strictly: one case, valid checksum,
// canonical 5-to-8 bit conversion. Cosmos account addresses are plain bech32.
func DecodeBech32(s string) (hrp string, data []byte, err error) {
	if s != strings.ToLower(s) && s != strings.ToUpper(s) {
		return "", nil, errors.New("bech32: mixed case")
	}
	s = strings.ToLower(s)
	i := strings.LastIndexByte(s, '1')
	if i < 1 || len(s)-i-1 < 6 {
		return "", nil, errors.New("bech32: bad separator or length")
	}
	hrp = s[:i]
	var d5 []byte
	for _, c := range s[i+1:] {
		p := strings.IndexRune(b32charset, c)
		if p < 0 {
			return "", nil, errors.New("bech32: invalid character")
		}
		d5 = append(d5, byte(p))
	}
	exp := make([]byte, 0, 2*len(hrp)+1)
	for _, c := range hrp {
		exp = append(exp, byte(c)>>5)
	}
	exp = append(exp, 0)
	for _, c := range hrp {
		exp = append(exp, byte(c)&31)
	}
	if b32polymod(append(exp, d5...)) != 1 {
		return "", nil, errors.New("bech32: bad checksum")
	}
	d5 = d5[:len(d5)-6]
	var acc uint32
	var bits uint
	for _, v := range d5 {
		acc = acc<<5 | uint32(v)
		bits += 5
		for bits >= 8 {
			bits -= 8
			data = append(data, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	if bits >= 5 || acc != 0 {
		return "", nil, errors.New("bech32: non-canonical padding")
	}
	return hrp, data, nil
}

// AddressBytes decodes an account address and checks its prefix.
func AddressBytes(s, prefix string) ([]byte, error) {
	hrp, b, err := DecodeBech32(s)
	if err != nil {
		return nil, err
	}
	if hrp != prefix {
		return nil, errors.New("address has prefix " + hrp + ", want " + prefix)
	}
	return b, nil
}
