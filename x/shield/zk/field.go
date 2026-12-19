// Package zk is the pure-Go (no Cosmos, no cgo) counterpart of the Rust av-shield crate's
// hashing, Merkle tree and public statement. Every function here must agree bit for bit with
// the Rust reference; zk_test.go pins that with the Rust known-answer vectors.
package zk

// Modulus is the BabyBear prime 2^31 - 2^27 + 1. All field elements are kept canonical (< Modulus).
const Modulus uint32 = 2013265921

func add(a, b uint32) uint32 {
	s := a + b // both < 2^31, no overflow
	if s >= Modulus {
		s -= Modulus
	}
	return s
}

func sub(a, b uint32) uint32 {
	if a >= b {
		return a - b
	}
	return a + Modulus - b
}

func mul(a, b uint32) uint32 { return uint32(uint64(a) * uint64(b) % uint64(Modulus)) }

// sbox is x^7, the Poseidon2 S-box for BabyBear.
func sbox(x uint32) uint32 {
	x2 := mul(x, x)
	x4 := mul(x2, x2)
	return mul(mul(x4, x2), x)
}

func halve(x uint32) uint32 {
	if x&1 == 0 {
		return x >> 1
	}
	return (x + Modulus) >> 1
}

func powMod(b, e uint32) uint32 {
	r := uint32(1)
	for ; e > 0; e >>= 1 {
		if e&1 == 1 {
			r = mul(r, b)
		}
		b = mul(b, b)
	}
	return r
}

// invPow2[k] = 2^-k mod p, for the exponents the width-16 internal layer uses.
var invPow2 = func() (t [28]uint32) {
	inv2 := powMod(2, Modulus-2)
	t[0] = 1
	for k := 1; k < len(t); k++ {
		t[k] = mul(t[k-1], inv2)
	}
	return
}()

// IsCanonical reports whether every element is below the modulus.
func IsCanonical(xs []uint32) bool {
	for _, x := range xs {
		if x >= Modulus {
			return false
		}
	}
	return true
}
