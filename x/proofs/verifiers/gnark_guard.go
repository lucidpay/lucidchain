// Length-prefix checks to run BEFORE gnark decoding. BN254 Groth16 only,
// circuits without commitments, compressed encoding (gnark v0.16.3).
package verifiers

import (
	"encoding/binary"
	"errors"
)

var errShape = errors.New("malformed groth16 encoding")

func compressed(b []byte, offs ...int) bool {
	for _, o := range offs {
		if b[o]&0xC0 == 0 {
			return false
		}
	}
	return true
}

func be(b []byte) uint64 { return uint64(binary.BigEndian.Uint32(b)) }

// BN254 Groth16, circuits WITHOUT commitments only.
func checkProof(b []byte) error {
	if len(b) != 164 || !compressed(b, 0, 32, 96) || be(b[128:]) != 0 {
		return errShape
	}
	return nil
}

func checkPublicWitness(b []byte, n int) error {
	if len(b) != 12+32*n || be(b) != uint64(n) || be(b[4:]) != 0 || be(b[8:]) != uint64(n) {
		return errShape
	}
	return nil
}

func checkVK(b []byte) error {
	if len(b) < 300 || (len(b)-300)%32 != 0 || !compressed(b, 0, 32, 64, 128, 192, 224) {
		return errShape
	}
	if be(b[288:]) != uint64((len(b)-300)/32) || binary.BigEndian.Uint64(b[len(b)-8:]) != 0 {
		return errShape
	}
	return nil
}
