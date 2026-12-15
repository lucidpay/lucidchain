package verifiers

import (
	"encoding/binary"
	"errors"
	"fmt"

	groth16bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	plonkbls12381 "github.com/consensys/gnark/backend/plonk/bls12-381"
	plonkbn254 "github.com/consensys/gnark/backend/plonk/bn254"
)

// maxEncodingLen bounds any key or proof. Raise it if a real key is larger.
const maxEncodingLen = 1 << 20

// frame walks a gnark encoding without allocating. Every declared count must
// fit in the bytes that are actually present, and every point must be
// compressed (an uncompressed point would shift all later offsets).
// Layouts are those of gnark v0.16.3: re-test on every upgrade.
type frame struct {
	b          []byte
	g1, g2     int  // compressed point sizes
	mask       byte // any of these bits set means "compressed"
	linesBytes int  // fixed-size KZG lines inside a PLONK verifying key
	err        error
}

func bn254Frame(b []byte) *frame {
	return &frame{b: b, g1: 32, g2: 64, mask: 0xC0, linesBytes: 2 * 2 * 66 * 128}
}

func bls12381Frame(b []byte) *frame {
	return &frame{b: b, g1: 48, g2: 96, mask: 0x80, linesBytes: 2 * 2 * 63 * 192}
}

func (f *frame) take(n int) []byte {
	if f.err != nil {
		return nil
	}
	if n < 0 || n > len(f.b) {
		f.err = errors.New("encoding is truncated")
		return nil
	}
	out := f.b[:n]
	f.b = f.b[n:]
	return out
}

func (f *frame) points(n, size int) {
	for i := 0; i < n && f.err == nil; i++ {
		if p := f.take(size); p != nil && p[0]&f.mask == 0 {
			f.err = errors.New("uncompressed point")
		}
	}
}

// count reads a uint32 length whose elements take at least elem bytes each.
func (f *frame) count(elem int) int {
	p := f.take(4)
	if p == nil {
		return 0
	}
	n := uint64(binary.BigEndian.Uint32(p))
	if n > uint64(len(f.b)/elem) {
		f.err = fmt.Errorf("declared count %d exceeds the data present", n)
		return 0
	}
	return int(n)
}

func (f *frame) g1Slice() { f.points(f.count(f.g1), f.g1) }

func (f *frame) groth16Proof() {
	f.points(1, f.g1) // Ar
	f.points(1, f.g2) // Bs
	f.points(1, f.g1) // Krs
	f.g1Slice()       // commitments
	f.points(1, f.g1) // commitment proof of knowledge
}

func (f *frame) groth16Key() {
	f.points(2, f.g1) // alpha, beta
	f.points(2, f.g2) // beta, gamma
	f.points(1, f.g1) // delta
	f.points(1, f.g2) // delta
	f.g1Slice()       // K
	for n, i := f.count(4), 0; i < n && f.err == nil; i++ {
		f.take(8 * f.count(8)) // public and commitment committed wires
	}
	f.points(2*f.count(2*f.g2), f.g2) // commitment keys
}

func (f *frame) plonkProof() {
	f.points(8, f.g1)        // L, R, O, Z, H[3], batched opening
	f.take(32 * f.count(32)) // claimed values
	f.points(1, f.g1)        // shifted opening
	f.take(32)
	f.g1Slice() // BSB22 commitments
}

func (f *frame) plonkKey() {
	// Current WriteTo format only: marker, version, then the key.
	f.take(8 + 8 + 8 + 32 + 32 + 8 + 32) // header, sizes and scalars
	f.points(8, f.g1)                    // S[3], Ql, Qr, Qm, Qo, Qk
	f.g1Slice()                          // Qcp
	f.points(1, f.g1)                    // KZG G1
	f.points(2, f.g2)                    // KZG G2
	f.take(f.linesBytes)
	f.take(8 * f.count(8)) // commitment constraint indexes
}

// checkFrame must run before obj.ReadFrom(bz). Unknown types are refused.
func checkFrame(obj any, bz []byte) error {
	if len(bz) > maxEncodingLen {
		return errors.New("encoding too large")
	}
	var f *frame
	switch obj.(type) {
	case *groth16bn254.Proof:
		f = bn254Frame(bz)
		f.groth16Proof()
	case *groth16bn254.VerifyingKey:
		f = bn254Frame(bz)
		f.groth16Key()
	case *plonkbn254.Proof:
		f = bn254Frame(bz)
		f.plonkProof()
	case *plonkbn254.VerifyingKey:
		f = bn254Frame(bz)
		f.plonkKey()
	case *groth16bls12381.Proof:
		f = bls12381Frame(bz)
		f.groth16Proof()
	case *groth16bls12381.VerifyingKey:
		f = bls12381Frame(bz)
		f.groth16Key()
	case *plonkbls12381.Proof:
		f = bls12381Frame(bz)
		f.plonkProof()
	case *plonkbls12381.VerifyingKey:
		f = bls12381Frame(bz)
		f.plonkKey()
	default:
		return fmt.Errorf("no frame check for %T", obj)
	}
	if f.err == nil && len(f.b) != 0 {
		return fmt.Errorf("%d trailing bytes", len(f.b))
	}
	return f.err
}
