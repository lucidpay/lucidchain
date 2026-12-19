package note

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lucidpay/lucidchain/x/shield/zk"
)

const chain = "lucidchain-local-1"

func mustKeys(t *testing.T, b byte) *Keys {
	t.Helper()
	k, err := DeriveKeys(bytes.Repeat([]byte{b}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// fixture: a note for `to`, its commitment, and the ciphertext.
func fixture(t *testing.T, to *Keys) (Note, zk.Digest, []byte) {
	t.Helper()
	rho, _ := RandomDigest()
	rnd, _ := RandomNoteRand()
	n := Note{Value: 12345678901234, Asset: 1, Rho: rho, Rand: rnd, Memo: []byte("hello")}
	cm := zk.NoteCommitment(&to.PK, n.Value, n.Asset, &rho, &rnd)
	ct, err := Encrypt(to.Address(), n, chain, 1, cm)
	if err != nil {
		t.Fatal(err)
	}
	return n, cm, ct
}

func TestRoundTrip(t *testing.T) {
	bob := mustKeys(t, 2)
	n, cm, ct := fixture(t, bob)
	if len(ct) != CiphertextBytes || CiphertextBytes != 1360 {
		t.Fatalf("ciphertext is %d bytes", len(ct))
	}
	got, err := bob.Decrypt(ct, chain, 1, cm, n.Rho, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Value != n.Value || got.Rand != n.Rand || !bytes.Equal(got.Memo, n.Memo) || got.Rho != n.Rho {
		t.Fatalf("mismatch: %+v", got)
	}
}

func TestWrongRecipientCannotRead(t *testing.T) {
	_, cm, ct := fixture(t, mustKeys(t, 2))
	eve := mustKeys(t, 3)
	rho, _ := RandomDigest()
	if _, err := eve.Decrypt(ct, chain, 1, cm, rho, 1); err != ErrNotForUs {
		t.Fatalf("got %v", err)
	}
}

func TestEveryByteIsAuthenticated(t *testing.T) {
	bob := mustKeys(t, 2)
	n, cm, ct := fixture(t, bob)
	for _, pos := range []int{0, 1, 1087, 1088, 1100, 1343, 1344, 1359} {
		m := bytes.Clone(ct)
		m[pos] ^= 1
		if _, err := bob.Decrypt(m, chain, 1, cm, n.Rho, 1); err != ErrNotForUs {
			t.Errorf("flip at %d accepted: %v", pos, err)
		}
	}
	for _, bad := range [][]byte{nil, ct[:1359], append(bytes.Clone(ct), 0)} {
		if _, err := bob.Decrypt(bad, chain, 1, cm, n.Rho, 1); err != ErrNotForUs {
			t.Errorf("wrong length %d accepted", len(bad))
		}
	}
}

func TestCiphertextIsBoundToItsContext(t *testing.T) {
	bob := mustKeys(t, 2)
	n, cm, ct := fixture(t, bob)
	cm2 := cm
	cm2[0] ^= 1
	cases := map[string]func() error{
		"other chain": func() error { _, e := bob.Decrypt(ct, "other-1", 1, cm, n.Rho, 1); return e },
		"other slot":  func() error { _, e := bob.Decrypt(ct, chain, 0, cm, n.Rho, 1); return e },
		"other cm":    func() error { _, e := bob.Decrypt(ct, chain, 1, cm2, n.Rho, 1); return e },
		"other rho":   func() error { r := n.Rho; r[0] ^= 1; _, e := bob.Decrypt(ct, chain, 1, cm, r, 1); return e },
		"other asset": func() error { _, e := bob.Decrypt(ct, chain, 1, cm, n.Rho, 2); return e },
	}
	for name, f := range cases {
		if f() != ErrNotForUs {
			t.Errorf("%s accepted", name)
		}
	}
}

// A malicious sender encrypts a note that does not match the commitment it puts on chain. The
// ciphertext is authentic, so only the commitment re-check protects the wallet.
func TestInconsistentNoteIsRejected(t *testing.T) {
	bob := mustKeys(t, 2)
	rho, _ := RandomDigest()
	rnd, _ := RandomNoteRand()
	lie := Note{Value: 1_000_000, Asset: 1, Rho: rho, Rand: rnd}
	realCM := zk.NoteCommitment(&bob.PK, 1, 1, &rho, &rnd) // chain committed to value 1
	ct, _ := Encrypt(bob.Address(), lie, chain, 0, realCM)
	if _, err := bob.Decrypt(ct, chain, 0, realCM, rho, 1); err != ErrNotForUs {
		t.Fatalf("inflated value accepted: %v", err)
	}
}

func TestNonCanonicalRandRejected(t *testing.T) {
	bob := mustKeys(t, 2)
	rho, _ := RandomDigest()
	var rnd zk.NoteRand
	rnd[3] = zk.Modulus // would alias another value inside the hash
	cm := zk.NoteCommitment(&bob.PK, 5, 1, &rho, &rnd)
	ct, _ := Encrypt(bob.Address(), Note{Value: 5, Rand: rnd}, chain, 0, cm)
	if _, err := bob.Decrypt(ct, chain, 0, cm, rho, 1); err != ErrNotForUs {
		t.Fatalf("got %v", err)
	}
}

func TestDummyLooksLikeAnyOtherCiphertextAndReadsForNobody(t *testing.T) {
	bob := mustKeys(t, 2)
	var cm zk.Digest
	d, err := Dummy(chain, 1, cm)
	if err != nil || len(d) != CiphertextBytes {
		t.Fatalf("dummy: %v len %d", err, len(d))
	}
	rho, _ := RandomDigest()
	if _, err := bob.Decrypt(d, chain, 1, cm, rho, 1); err != ErrNotForUs {
		t.Fatal("dummy decrypted")
	}
}

func TestMemoLimit(t *testing.T) {
	bob := mustKeys(t, 2)
	var cm zk.Digest
	if _, err := Encrypt(bob.Address(), Note{Memo: make([]byte, MaxMemoBytes+1)}, chain, 0, cm); err != ErrMemoTooBig {
		t.Fatal(err)
	}
	if _, err := Encrypt(bob.Address(), Note{Memo: make([]byte, MaxMemoBytes)}, chain, 0, cm); err != nil {
		t.Fatal(err)
	}
}

func TestKeyDerivation(t *testing.T) {
	a1, a2, b := mustKeys(t, 1), mustKeys(t, 1), mustKeys(t, 2)
	if a1.SK != a2.SK || a1.PK != a2.PK || a1.Address().String() != a2.Address().String() {
		t.Fatal("derivation is not deterministic")
	}
	if a1.SK == b.SK || a1.PK == b.PK {
		t.Fatal("different seeds gave the same keys")
	}
	if !zk.IsCanonical(a1.SK[:]) || a1.PK != zk.DerivePK(&a1.SK) {
		t.Fatal("sk not canonical or pk mismatch")
	}
	if _, err := DeriveKeys(make([]byte, 31)); err == nil {
		t.Fatal("short seed accepted")
	}
}

func TestAddress(t *testing.T) {
	k := mustKeys(t, 7)
	s := k.Address().String()
	t.Logf("address is %d chars", len(s))
	a, err := ParseAddress(s)
	if err != nil || a.PK != k.PK || !bytes.Equal(a.Enc.Bytes(), k.Dec.EncapsulationKey().Bytes()) {
		t.Fatalf("round trip: %v", err)
	}
	// the parsed address encrypts to the same wallet
	rho, _ := RandomDigest()
	rnd, _ := RandomNoteRand()
	cm := zk.NoteCommitment(&k.PK, 9, 1, &rho, &rnd)
	ct, err := Encrypt(a, Note{Value: 9, Rand: rnd}, chain, 0, cm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Decrypt(ct, chain, 0, cm, rho, 1); err != nil {
		t.Fatal(err)
	}
	bad := []string{
		"", "cosmos1abc", strings.Replace(s, AddressPrefix, "lcshield2", 1),
		s[:len(s)-1], s + "A",
		s[:20] + string(rune(s[20]^1)) + s[21:], // flipped character: checksum or format must fail
	}
	for _, b := range bad {
		if _, err := ParseAddress(b); err == nil {
			t.Errorf("accepted %.30q", b)
		}
	}
}

func TestRandomHelpersAreCanonical(t *testing.T) {
	for i := 0; i < 200; i++ {
		d, _ := RandomDigest()
		r, _ := RandomNoteRand()
		s, _ := RandomSecretKey()
		if !zk.IsCanonical(d[:]) || !zk.IsCanonical(r[:]) || !zk.IsCanonical(s[:]) {
			t.Fatal("non-canonical sample")
		}
	}
}

func BenchmarkScan(b *testing.B) { // wallet cost per on-chain ciphertext it is not the recipient of
	bob, eve := mustKeysB(2), mustKeysB(3)
	rho, _ := RandomDigest()
	rnd, _ := RandomNoteRand()
	cm := zk.NoteCommitment(&eve.PK, 1, 1, &rho, &rnd)
	ct, _ := Encrypt(eve.Address(), Note{Value: 1, Rand: rnd}, chain, 0, cm)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bob.Decrypt(ct, chain, 0, cm, rho, 1)
	}
}

func mustKeysB(x byte) *Keys {
	k, _ := DeriveKeys(bytes.Repeat([]byte{x}, SeedSize))
	return k
}
