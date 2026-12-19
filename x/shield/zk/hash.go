package zk

// Domain-separated Poseidon2 sponge (rate 8, capacity 8), mirroring av-shield/src/hash.rs.
//   pk  = H_PK(sk)                       1 perm
//   cm  = H_NOTE(pk | rho | v,asset,rnd) 3 perms
//   nf  = H_NF(sk | rho)                 2 perms
//   node = Poseidon2(left | right)[0..8] 1 perm

const (
	Rate          = 8
	DigestElems   = 8
	SkElems       = 8
	CapRandElems  = 7
	RateRandElems = 3
	NoteRandElems = CapRandElems + RateRandElems
	AmountLimbs   = 4
	LimbBits      = 16
	DomPK         = 0x4156_5301
	DomNote       = 0x4156_5302
	DomNF         = 0x4156_5303
)

type (
	Digest    = [DigestElems]uint32
	SecretKey = [SkElems]uint32
	NoteRand  = [NoteRandElems]uint32
)

func fresh(domain uint32) State {
	var s State
	s[Rate] = domain
	return s
}

func absorb(s *State, block *[Rate]uint32) {
	for i, b := range block {
		s[i] = add(s[i], b)
	}
	Permute(s)
}

func digestOf(s *State) (d Digest) {
	copy(d[:], s[:DigestElems])
	return
}

// AmountToLimbs splits a value into four 16-bit limbs, least significant first.
func AmountToLimbs(v uint64) (l [AmountLimbs]uint32) {
	for j := range l {
		l[j] = uint32(v >> (LimbBits * j) & 0xffff)
	}
	return
}

// LimbsToAmount is the inverse; ok is false if any limb is >= 2^16.
func LimbsToAmount(l [AmountLimbs]uint32) (v uint64, ok bool) {
	for j, x := range l {
		if x >= 1<<LimbBits {
			return 0, false
		}
		v |= uint64(x) << (LimbBits * j)
	}
	return v, true
}

// DerivePK is the owner key pk = H_PK(sk).
func DerivePK(sk *SecretKey) Digest {
	s := fresh(DomPK)
	absorb(&s, sk)
	return digestOf(&s)
}

// NoteCommitment commits to (pk, value, asset, rho, rand). asset and every digest/rand element must be canonical.
func NoteCommitment(pk *Digest, value uint64, asset uint32, rho *Digest, rnd *NoteRand) Digest {
	s := fresh(DomNote)
	copy(s[Rate+1:], rnd[:CapRandElems])
	absorb(&s, pk)
	absorb(&s, rho)
	var b3 [Rate]uint32
	l := AmountToLimbs(value)
	copy(b3[:AmountLimbs], l[:])
	b3[AmountLimbs] = asset
	copy(b3[AmountLimbs+1:], rnd[CapRandElems:])
	absorb(&s, &b3)
	return digestOf(&s)
}

// Nullifier is nf = H_NF(sk | rho).
func Nullifier(sk *SecretKey, rho *Digest) Digest {
	s := fresh(DomNF)
	absorb(&s, sk)
	absorb(&s, rho)
	return digestOf(&s)
}

// Compress is a Merkle node: the first 8 outputs of the permutation of (left | right).
func Compress(left, right *Digest) Digest {
	var s State
	copy(s[:DigestElems], left[:])
	copy(s[DigestElems:], right[:])
	Permute(&s)
	return digestOf(&s)
}
