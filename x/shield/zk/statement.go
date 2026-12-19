package zk

import "errors"

// The public statement of one shielded transaction, mirroring av-shield/src/statement.rs
// (NUM_PUBLIC_VALUES = 69). FromValues enforces every rule the AIR relies on; a verifier that
// skips it is unsound.
//
//	0..16   binding limbs (16 x 16 bits, least significant first)
//	16      asset            17..25  anchor      25..41  nullifiers (2 x 8)
//	41..57  output commitments (2 x 8)
//	57..61  v_pub_in   61..65  v_pub_out   65..69  fee      (4 x 16-bit limbs each)
const (
	NIn           = 2
	NOut          = 2
	BindingLimbs  = 16
	PVBinding     = 0
	PVAsset       = PVBinding + BindingLimbs
	PVAnchor      = PVAsset + 1
	PVNF          = PVAnchor + DigestElems
	PVCmOut       = PVNF + NIn*DigestElems
	PVVIn         = PVCmOut + NOut*DigestElems
	PVVOut        = PVVIn + AmountLimbs
	PVFee         = PVVOut + AmountLimbs
	NumPublicVals = PVFee + AmountLimbs
)

var (
	ErrWrongLength         = errors.New("shield: wrong number of public values")
	ErrNotCanonical        = errors.New("shield: public value is not a canonical field element")
	ErrBindingLimbTooLarge = errors.New("shield: binding limb >= 2^16")
	ErrAmountLimbTooLarge  = errors.New("shield: amount limb >= 2^16")
	ErrDuplicateNullifier  = errors.New("shield: duplicate nullifier in one transaction")
	ErrDuplicateCommitment = errors.New("shield: duplicate output commitment in one transaction")
	ErrBothPublicFlows     = errors.New("shield: v_pub_in and v_pub_out are both nonzero")
)

// Statement is the public part of a shielded transaction.
type Statement struct {
	Binding    [BindingLimbs]uint32
	Asset      uint32
	Anchor     Digest
	Nullifiers [NIn]Digest
	CmOut      [NOut]Digest
	VPubIn     uint64
	VPubOut    uint64
	Fee        uint64
}

func digestAt(v []uint32, at int) (d Digest) { copy(d[:], v[at:at+DigestElems]); return }

func amountAt(v []uint32, at int) (uint64, error) {
	var l [AmountLimbs]uint32
	copy(l[:], v[at:at+AmountLimbs])
	a, ok := LimbsToAmount(l)
	if !ok {
		return 0, ErrAmountLimbTooLarge
	}
	return a, nil
}

// ParseStatement parses and fully validates public values, in the same order as Rust's
// Statement::from_values.
func ParseStatement(v []uint32) (*Statement, error) {
	if len(v) != NumPublicVals {
		return nil, ErrWrongLength
	}
	if !IsCanonical(v) {
		return nil, ErrNotCanonical
	}
	st := &Statement{Asset: v[PVAsset], Anchor: digestAt(v, PVAnchor)}
	copy(st.Binding[:], v[:BindingLimbs])
	for _, x := range st.Binding {
		if x >= 1<<16 {
			return nil, ErrBindingLimbTooLarge
		}
	}
	for i := range st.Nullifiers {
		st.Nullifiers[i] = digestAt(v, PVNF+i*DigestElems)
	}
	for j := range st.CmOut {
		st.CmOut[j] = digestAt(v, PVCmOut+j*DigestElems)
	}
	for i := 0; i < NIn; i++ {
		for k := i + 1; k < NIn; k++ {
			if st.Nullifiers[i] == st.Nullifiers[k] {
				return nil, ErrDuplicateNullifier
			}
		}
	}
	for i := 0; i < NOut; i++ {
		for k := i + 1; k < NOut; k++ {
			if st.CmOut[i] == st.CmOut[k] {
				return nil, ErrDuplicateCommitment
			}
		}
	}
	var err error
	if st.VPubIn, err = amountAt(v, PVVIn); err != nil {
		return nil, err
	}
	if st.VPubOut, err = amountAt(v, PVVOut); err != nil {
		return nil, err
	}
	if st.Fee, err = amountAt(v, PVFee); err != nil {
		return nil, err
	}
	if st.VPubIn != 0 && st.VPubOut != 0 {
		return nil, ErrBothPublicFlows
	}
	return st, nil
}

// Values returns the 69 public values in the layout the AIR reads.
func (s *Statement) Values() []uint32 {
	v := make([]uint32, 0, NumPublicVals)
	v = append(v, s.Binding[:]...)
	v = append(v, s.Asset)
	v = append(v, s.Anchor[:]...)
	for i := range s.Nullifiers {
		v = append(v, s.Nullifiers[i][:]...)
	}
	for j := range s.CmOut {
		v = append(v, s.CmOut[j][:]...)
	}
	for _, a := range [3]uint64{s.VPubIn, s.VPubOut, s.Fee} {
		l := AmountToLimbs(a)
		v = append(v, l[:]...)
	}
	return v
}

// EncodePublicInputs is the canonical wire encoding: u32 LE count, then the values as u32 LE.
func EncodePublicInputs(vals []uint32) []byte {
	b := make([]byte, 4+4*len(vals))
	putU32(b, uint32(len(vals)))
	for i, x := range vals {
		putU32(b[4+4*i:], x)
	}
	return b
}

func putU32(b []byte, x uint32) {
	b[0], b[1], b[2], b[3] = byte(x), byte(x>>8), byte(x>>16), byte(x>>24)
}
