package zk

import "testing"

var (
	tSK   = SecretKey{1, 2, 3, 4, 5, 6, 7, 8}
	tRHO  = Digest{11, 12, 13, 14, 15, 16, 17, 18}
	tRAND = NoteRand{21, 22, 23, 24, 25, 26, 27, 28, 29, 30}
)

// Known answers printed by the Rust av-shield crate (src/hash.rs, `known_answers`). Any mismatch
// means the Go port and the Rust AIR disagree and the chain would reject every honest proof.
var (
	katPK   = Digest{321859570, 1538464872, 1051911368, 1200107489, 1948552753, 834593280, 1720972006, 1185051296}
	katCM   = Digest{1961785245, 1569181139, 1653362951, 1291979543, 561627228, 1832239701, 565104843, 1603162131}
	katNF   = Digest{1677154158, 352795829, 822030736, 305751121, 807805123, 393623291, 1939762237, 1963270819}
	katNode = Digest{492048464, 957876581, 320475571, 999460487, 445725888, 614870340, 198459373, 206981892}
)

func TestRustKnownAnswers(t *testing.T) {
	pk := DerivePK(&tSK)
	if pk != katPK {
		t.Fatalf("pk: got %v", pk)
	}
	if cm := NoteCommitment(&pk, 5, 1, &tRHO, &tRAND); cm != katCM {
		t.Fatalf("cm: got %v", cm)
	}
	if nf := Nullifier(&tSK, &tRHO); nf != katNF {
		t.Fatalf("nf: got %v", nf)
	}
	if n := Compress(&tRHO, &pk); n != katNode {
		t.Fatalf("node: got %v", n)
	}
}

// Vectors from the Python transcription of Plonky3 (ref/tree_vectors.py), which itself matches the
// four Rust KATs above. Replace with Rust-printed values when av-shield gains a KAT exporter.
func leaf(i uint32) (d Digest) {
	for k := range d {
		d[k] = 1000*i + uint32(k) + 1
	}
	return
}

func TestZeroHashesAndRoots(t *testing.T) {
	z := ZeroHashes()
	if z[0] != (Digest{}) {
		t.Fatal("z[0] must be the zero digest")
	}
	if z[1] != (Digest{1168947398, 128782440, 747404447, 883925857, 360581875, 1704698758, 1878363991, 1054281681}) {
		t.Fatalf("z[1] = %v", z[1])
	}
	want32 := Digest{1186787855, 1424802093, 1548992398, 84295169, 1104733990, 1813118698, 114293109, 261701629}
	if z[32] != want32 || EmptyRoot() != want32 {
		t.Fatalf("z[32] = %v", z[32])
	}
	want := map[int]Digest{
		1:  {1443244283, 1647312335, 1397533705, 763982515, 1708241321, 1370457446, 1881454861, 1773781604},
		2:  {904833296, 483466475, 1547355897, 929983085, 501667884, 446922103, 155048173, 1561204632},
		3:  {1144786244, 1696597788, 825233938, 1386533092, 1086231251, 1407289275, 572541814, 522022241},
		10: {1519126784, 401981895, 1187038575, 4024913, 644305541, 974302722, 736441386, 1783871954},
	}
	var f Frontier
	for i := uint32(0); i < 10; i++ {
		idx, root, ok := f.Append(leaf(i))
		if !ok || idx != uint64(i) {
			t.Fatalf("append %d: idx=%d ok=%v", i, idx, ok)
		}
		if w, has := want[int(i)+1]; has && root != w {
			t.Fatalf("root after %d leaves: got %v want %v", i+1, root, w)
		}
	}
}

// refTree is the sparse reference tree (a port of av-shield/src/tree.rs), used only to cross-check the frontier.
type refTree struct {
	nodes map[[2]uint64]Digest
	n     uint64
}

func (r *refTree) node(l int, i uint64) Digest {
	if d, ok := r.nodes[[2]uint64{uint64(l), i}]; ok {
		return d
	}
	z := ZeroHashes()
	return z[l]
}

func (r *refTree) append(lf Digest) (uint64, Digest) {
	idx := r.n
	r.n++
	r.nodes[[2]uint64{0, idx}] = lf
	cur := lf
	for h := 0; h < TreeDepth; h++ {
		i := idx >> h
		sib := r.node(h, i^1)
		if i&1 == 0 {
			cur = Compress(&cur, &sib)
		} else {
			cur = Compress(&sib, &cur)
		}
		r.nodes[[2]uint64{uint64(h + 1), i >> 1}] = cur
	}
	return idx, cur
}

func (r *refTree) path(idx uint64) []Digest {
	p := make([]Digest, TreeDepth)
	for h := range p {
		p[h] = r.node(h, (idx>>h)^1)
	}
	return p
}

func TestFrontierMatchesSparseTreeAndPathsVerify(t *testing.T) {
	r := &refTree{nodes: map[[2]uint64]Digest{}}
	var f Frontier
	var root Digest
	for i := uint32(0); i < 37; i++ {
		_, want := r.append(leaf(i))
		_, got, _ := f.Append(leaf(i))
		if got != want {
			t.Fatalf("leaf %d: frontier root %v != sparse root %v", i, got, want)
		}
		root = got
	}
	for i := uint64(0); i < 37; i++ {
		if RootFromPath(leaf(uint32(i)), i, r.path(i)) != root {
			t.Fatalf("path for leaf %d does not reach the root", i)
		}
		if RootFromPath(leaf(uint32(i)), i^1, r.path(i)) == root {
			t.Fatalf("wrong position verified for leaf %d", i)
		}
	}
	if got := r.path(3)[0]; got != (Digest{2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008}) {
		t.Fatalf("level-0 sibling of leaf 3 = %v", got)
	}
}

func TestFrontierFull(t *testing.T) {
	f := Frontier{Next: 1 << TreeDepth}
	if _, _, ok := f.Append(Digest{}); ok {
		t.Fatal("a full tree must refuse to append")
	}
}

// ---- statement ----

func goodStatement() *Statement {
	var s Statement
	for i := range s.Binding {
		s.Binding[i] = 7
	}
	s.Asset = 1
	for k := 0; k < 8; k++ {
		s.Anchor[k] = uint32(100 + k)
		s.Nullifiers[0][k] = uint32(200 + k)
		s.Nullifiers[1][k] = uint32(300 + k)
		s.CmOut[0][k] = uint32(400 + k)
		s.CmOut[1][k] = uint32(500 + k)
	}
	s.Fee = 2
	return &s
}

func TestStatementLayoutAndRoundTrip(t *testing.T) {
	if NumPublicVals != 69 || PVAsset != 16 || PVAnchor != 17 || PVNF != 25 || PVCmOut != 41 || PVVIn != 57 || PVVOut != 61 || PVFee != 65 {
		t.Fatal("public value layout drifted from the Rust statement.rs layout")
	}
	s := goodStatement()
	s.VPubIn = 1<<63 + 12345
	got, err := ParseStatement(s.Values())
	if err != nil || *got != *s {
		t.Fatalf("round trip: %v %v", got, err)
	}
	enc := EncodePublicInputs(s.Values())
	if len(enc) != 4+4*69 || enc[0] != 69 || enc[1] != 0 {
		t.Fatalf("bad encoding header: % x", enc[:8])
	}
}

func TestStatementRules(t *testing.T) {
	ok := goodStatement().Values()
	mut := func(f func(v []uint32)) []uint32 { v := append([]uint32(nil), ok...); f(v); return v }
	cases := []struct {
		name string
		vals []uint32
		want error
	}{
		{"short", ok[:68], ErrWrongLength},
		{"long", append(append([]uint32(nil), ok...), 0), ErrWrongLength},
		{"non-canonical", mut(func(v []uint32) { v[PVAsset] = Modulus }), ErrNotCanonical},
		{"binding limb", mut(func(v []uint32) { v[0] = 1 << 16 }), ErrBindingLimbTooLarge},
		{"fee limb", mut(func(v []uint32) { v[PVFee+3] = 1 << 16 }), ErrAmountLimbTooLarge},
		{"vin limb", mut(func(v []uint32) { v[PVVIn+1] = 1 << 16 }), ErrAmountLimbTooLarge},
		{"dup nullifier", mut(func(v []uint32) { copy(v[PVNF+8:PVNF+16], v[PVNF:PVNF+8]) }), ErrDuplicateNullifier},
		{"dup commitment", mut(func(v []uint32) { copy(v[PVCmOut+8:PVCmOut+16], v[PVCmOut:PVCmOut+8]) }), ErrDuplicateCommitment},
		{"both flows", mut(func(v []uint32) { v[PVVIn], v[PVVOut] = 1, 1 }), ErrBothPublicFlows},
	}
	for _, c := range cases {
		if _, err := ParseStatement(c.vals); err != c.want {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
	}
}

// ---- binding ----

func TestBindingLimbSplit(t *testing.T) {
	var d [32]byte
	for i := range d {
		d[i] = byte(i)
	}
	l := BindingToLimbs(d)
	// big-endian 256-bit integer, least significant limb first: limb0 = bytes 30,31; limb15 = bytes 0,1
	if l[0] != 0x1e1f || l[1] != 0x1c1d || l[15] != 0x0001 {
		t.Fatalf("limbs = %x", l)
	}
	for _, x := range l {
		if x >= 1<<16 {
			t.Fatal("limb too large")
		}
	}
}

func TestBindingCoversEveryField(t *testing.T) {
	base := BindingFields{ChainID: "lucid-1", Denom: "ulucid", Submitter: []byte{1, 2}, Recipient: []byte{3}, Ciphertexts: [][]byte{{9, 9}, {8}}}
	b0 := ComputeBinding(base)
	vk := base
	vk.VKID[0] = 1
	variants := map[string]BindingFields{"chain": func() BindingFields { f := base; f.ChainID = "lucid-2"; return f }(),
		"vk":    vk,
		"denom": func() BindingFields { f := base; f.Denom = "uother"; return f }(),
		"sub":   func() BindingFields { f := base; f.Submitter = []byte{1, 3}; return f }(),
		"rcpt":  func() BindingFields { f := base; f.Recipient = nil; return f }(),
		"ct0":   func() BindingFields { f := base; f.Ciphertexts = [][]byte{{9, 8}, {8}}; return f }(),
		"ctn":   func() BindingFields { f := base; f.Ciphertexts = [][]byte{{9, 9}}; return f }(),
		// length prefixes: moving a byte between adjacent fields must change the hash
		"shift": func() BindingFields { f := base; f.Submitter = []byte{1}; f.Recipient = []byte{2, 3}; return f }(),
	}
	for name, f := range variants {
		if ComputeBinding(f) == b0 {
			t.Errorf("binding ignores %s", name)
		}
	}
}

// ---- performance: informs the gas charged per shielded transaction ----

func BenchmarkPermute(b *testing.B) {
	var s State
	for i := range s {
		s[i] = uint32(i + 1)
	}
	for i := 0; i < b.N; i++ {
		Permute(&s)
	}
}

func BenchmarkFrontierAppend(b *testing.B) {
	var f Frontier
	for i := 0; i < b.N; i++ {
		f.Append(leaf(uint32(i)))
	}
}
