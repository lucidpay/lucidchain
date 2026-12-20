package verifiers

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/lucidpay/lucidchain/x/proofs/types"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

type fakeTransport struct {
	calls int
	last  PQRequest
	fn    func(PQRequest) (PQResponse, error)
}

func (f *fakeTransport) Verify(r PQRequest) (PQResponse, error) {
	f.calls++
	f.last = r
	return f.fn(r)
}

func goodStmt() *zk.Statement {
	var s zk.Statement
	for i := range s.Binding {
		s.Binding[i] = 7
	}
	s.Asset = 1
	for k := 0; k < 8; k++ {
		s.Anchor[k] = uint32(100 + k)
		s.Nullifiers[0][k], s.Nullifiers[1][k] = uint32(200+k), uint32(300+k)
		s.CmOut[0][k], s.CmOut[1][k] = uint32(400+k), uint32(500+k)
	}
	s.Fee = 2
	return &s
}

var genuineProof = bytes.Repeat([]byte{0xab}, 1000)

// modelGuest behaves like the Rust guest for the rules the self-check probes: statement rules first
// (MALFORMED), then INVALID for any statement/proof other than the one genuine pair.
func modelGuest(genuinePub []byte, enforceRules bool) func(PQRequest) (PQResponse, error) {
	return func(r PQRequest) (PQResponse, error) {
		if r.VKID != PQShieldVKID {
			return PQResponse{}, errors.New("unknown vk_id")
		}
		if enforceRules {
			n := len(r.PublicInputs)/4 - 1
			vals := make([]uint32, n)
			for i := range vals {
				vals[i] = uint32(r.PublicInputs[4+4*i]) | uint32(r.PublicInputs[5+4*i])<<8 | uint32(r.PublicInputs[6+4*i])<<16 | uint32(r.PublicInputs[7+4*i])<<24
			}
			if _, err := zk.ParseStatement(vals); err != nil {
				return PQResponse{Status: StatusMalformed}, nil
			}
		}
		if bytes.Equal(r.PublicInputs, genuinePub) && bytes.Equal(r.Proof, genuineProof) {
			return PQResponse{Status: StatusValid}, nil
		}
		return PQResponse{Status: StatusInvalid}, nil
	}
}

func TestShieldVerifyRejectsBadStatementsWithoutTouchingTheGuest(t *testing.T) {
	ft := &fakeTransport{fn: func(PQRequest) (PQResponse, error) { return PQResponse{Status: StatusValid}, nil }}
	v := NewShieldPQ(ft, PQWireMaxProofBytes)
	ok := goodStmt().Values()
	mut := func(f func([]uint32)) []uint32 { m := append([]uint32(nil), ok...); f(m); return m }
	bad := map[string][]uint32{
		"short":     ok[:68],
		"long":      append(append([]uint32(nil), ok...), 0),
		"noncanon":  mut(func(m []uint32) { m[zk.PVAsset] = zk.Modulus }),
		"dup nf":    mut(func(m []uint32) { copy(m[zk.PVNF+8:zk.PVNF+16], m[zk.PVNF:zk.PVNF+8]) }),
		"both flow": mut(func(m []uint32) { m[zk.PVVIn], m[zk.PVVOut] = 1, 1 }),
	}
	for name, vals := range bad {
		err := v.Verify(vals, genuineProof)
		if err == nil || errors.Is(err, types.ErrVerifierFault) {
			t.Errorf("%s: want a deterministic rejection, got %v", name, err)
		}
	}
	if ft.calls != 0 {
		t.Fatalf("the guest was called %d times for statements Go can reject", ft.calls)
	}
	if err := v.Verify(ok, nil); err == nil {
		t.Fatal("empty proof accepted")
	}
	if err := v.Verify(ok, make([]byte, PQWireMaxProofBytes+1)); err == nil || ft.calls != 0 {
		t.Fatal("oversize proof must be rejected before the transport")
	}
}

func TestShieldVerifyFramingAndStatusMapping(t *testing.T) {
	var status Status
	var terr error
	ft := &fakeTransport{fn: func(PQRequest) (PQResponse, error) { return PQResponse{Status: status}, terr }}
	v := NewShieldPQ(ft, PQWireMaxProofBytes)
	vals := goodStmt().Values()

	if err := v.Verify(vals, genuineProof); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if ft.last.VKID != PQShieldVKID || len(ft.last.PublicInputs) != shieldWireMaxPublicInputBytes || ft.last.PublicInputs[0] != 69 {
		t.Fatalf("bad request: vk=%x pubLen=%d", ft.last.VKID[:4], len(ft.last.PublicInputs))
	}
	status = StatusInvalid
	if err := v.Verify(vals, genuineProof); !errors.Is(err, ErrShieldInvalid) {
		t.Fatalf("invalid: %v", err)
	}
	status = StatusMalformed
	if err := v.Verify(vals, genuineProof); !errors.Is(err, ErrShieldMalformed) {
		t.Fatalf("malformed: %v", err)
	}
	status = 3
	if err := v.Verify(vals, genuineProof); !errors.Is(err, types.ErrVerifierFault) {
		t.Fatalf("unknown status must be a fault: %v", err)
	}
	status, terr = StatusValid, errors.New("wasm trapped")
	if err := v.Verify(vals, genuineProof); !errors.Is(err, types.ErrVerifierFault) {
		t.Fatalf("transport error must be a fault: %v", err)
	}
}

func TestShieldSelfCheck(t *testing.T) {
	pub := zk.EncodePublicInputs(goodStmt().Values())
	answers := []PQKnownAnswer{{VKID: PQShieldVKID, Pub: pub, Proof: genuineProof}}

	// a guest that follows the rules passes
	if err := ShieldSelfCheck(&fakeTransport{fn: modelGuest(pub, true)}, answers); err != nil {
		t.Fatalf("correct guest rejected: %v", err)
	}
	// a guest that does not enforce the statement rules (e.g. accepts a duplicate nullifier) is caught
	if err := ShieldSelfCheck(&fakeTransport{fn: modelGuest(pub, false)}, answers); err == nil {
		t.Fatal("a guest without statement rules passed the self-check")
	}
	// a guest that accepts everything is caught
	all := func(PQRequest) (PQResponse, error) { return PQResponse{Status: StatusValid}, nil }
	if err := ShieldSelfCheck(&fakeTransport{fn: all}, answers); err == nil {
		t.Fatal("accept-all guest passed the self-check")
	}
	// a flipped proof that merely decodes as MALFORMED must NOT fail the self-check (the zone bug)
	mal := modelGuest(pub, true)
	wrapped := func(r PQRequest) (PQResponse, error) {
		if bytes.Equal(r.PublicInputs, pub) && !bytes.Equal(r.Proof, genuineProof) {
			return PQResponse{Status: StatusMalformed}, nil
		}
		return mal(r)
	}
	if err := ShieldSelfCheck(&fakeTransport{fn: wrapped}, answers); err != nil {
		t.Fatalf("flipped proof classified MALFORMED must be accepted: %v", err)
	}
	// wrong embedded public-input size is a deployment error
	if err := ShieldSelfCheck(&fakeTransport{fn: modelGuest(pub, true)}, []PQKnownAnswer{{VKID: PQShieldVKID, Pub: pub[:100], Proof: genuineProof}}); err == nil {
		t.Fatal("short embedded public inputs accepted")
	}
	if err := ShieldSelfCheck(&fakeTransport{fn: modelGuest(pub, true)}, nil); err == nil {
		t.Fatal("empty answers accepted")
	}
}

func TestShieldWireLimitsAreIndependentOfZone(t *testing.T) {
	if shieldWireMaxPublicInputBytes != 280 || wireMaxPublicInputBytes != 260 {
		t.Fatalf("shield=%d zone=%d", shieldWireMaxPublicInputBytes, wireMaxPublicInputBytes)
	}
	// the zone transport default is unchanged when maxPub is unset
	if (&WasmTransport{}).maxPub != 0 {
		t.Fatal("zero value must keep the zone default")
	}
}

func BenchmarkShieldVerify(b *testing.B) {
	v, closeFn, err := DefaultShieldPQ(context.Background(), ShieldPQConfig{MaxInstances: 1, Timeout: 30 * time.Second, MemoryPages: 256})
	if err != nil {
		b.Fatal(err)
	}
	defer closeFn()
	ka := ShieldKnownAnswers()[0]
	vals := make([]uint32, 0, ShieldNumPublicValues)
	for i := 4; i+4 <= len(ka.Pub); i += 4 { // skip the 4-byte count header
		vals = append(vals, binary.LittleEndian.Uint32(ka.Pub[i:]))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.Verify(vals, ka.Proof); err != nil {
			b.Fatal(err)
		}
	}
}
