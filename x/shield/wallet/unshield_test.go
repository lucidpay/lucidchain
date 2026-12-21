package wallet

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"testing"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// The test binary doubles as a fake prover: it answers like the Rust one, without a proof.
func TestMain(m *testing.M) {
	mode := os.Getenv("FAKE_PROVER")
	if mode == "" {
		os.Exit(m.Run())
	}
	raw, _ := io.ReadAll(os.Stdin)
	var r proverRequest
	if err := json.Unmarshal(raw, &r); err != nil {
		os.Exit(1)
	}
	b64 := base64.StdEncoding.EncodeToString
	var nf, cm []string
	var nfd []zk.Digest
	for _, in := range r.Inputs {
		sk, rho := zk.SecretKey(in.SK), zk.Digest(in.Rho)
		d := zk.Nullifier(&sk, &rho)
		nfd, nf = append(nfd, d), append(nf, b64(digestLE(d)))
	}
	for j, o := range r.Outputs {
		pk, rnd := zk.Digest(o.PK), zk.NoteRand(o.Rand)
		cm = append(cm, b64(digestLE(zk.NoteCommitment(&pk, o.Value, r.AssetID, &nfd[j], &rnd))))
	}
	var cts [][]byte
	for _, c := range r.Ciphertexts {
		b, _ := base64.StdEncoding.DecodeString(c)
		cts = append(cts, b)
	}
	sub, _ := AddressBytes(r.Submitter, r.AddressPrefix)
	rcpt, _ := AddressBytes(r.Recipient, r.AddressPrefix)
	vk, _ := hex.DecodeString(ExpectedVKID)
	bind := zk.ComputeBinding(zk.BindingFields{ChainID: r.ChainID, VKID: [32]byte(vk), Denom: r.Denom,
		Submitter: sub, Recipient: rcpt, Ciphertexts: cts})
	out := r.VPubOut
	if mode == "evil" {
		out++
	}
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	json.NewEncoder(os.Stdout).Encode(map[string]any{"vk_id": ExpectedVKID, "binding": hex.EncodeToString(bind[:]),
		"message": map[string]any{"@type": "/lucidchain.shield.v1.MsgShieldedTransfer", "submitter": r.Submitter,
			"denom": r.Denom, "recipient": r.Recipient, "anchor": b64(digestLE(r.Anchor)), "nullifiers": nf,
			"cm_out": cm, "v_pub_in": u(r.VPubIn), "v_pub_out": u(out), "fee": u(r.Fee), "ciphertexts": r.Ciphertexts}})
}

func fakeAddr(fill byte) string {
	data := make([]byte, 32) // 20 bytes as 5-bit groups
	for i := range data {
		data[i] = fill & 31
	}
	hrp := "cosmos"
	var v []byte
	for _, c := range hrp {
		v = append(v, byte(c)>>5)
	}
	v = append(v, 0)
	for _, c := range hrp {
		v = append(v, byte(c)&31)
	}
	v = append(append(v, data...), 0, 0, 0, 0, 0, 0)
	p := b32polymod(v) ^ 1
	s := hrp + "1"
	for _, d := range data {
		s += string(b32charset[d])
	}
	for i := 0; i < 6; i++ {
		s += string(b32charset[(p>>(5*(5-i)))&31])
	}
	return s
}

func TestPathMatchesFrontier(t *testing.T) {
	h, f := NewHistory(), zk.Frontier{}
	var root zk.Digest
	for n := 0; n < 9; n++ {
		leaf := zk.Digest{uint32(n + 1)}
		h.leaves[uint64(n)] = leaf
		_, root, _ = f.Append(leaf)
		for i := 0; i <= n; i++ {
			path, got, err := h.Path(uint64(i))
			if err != nil || got != root || zk.RootFromPath(h.leaves[uint64(i)], uint64(i), path) != root {
				t.Fatalf("size %d leaf %d: %v", n+1, i, err)
			}
		}
	}
	delete(h.leaves, 3)
	if _, _, err := h.Path(0); err == nil {
		t.Fatal("a gap must be an error")
	}
}

func TestBuildUnshield(t *testing.T) {
	keys, err := note.DeriveKeys(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	h := NewHistory()
	for i, v := range []uint64{700, 600} {
		rho, _ := note.RandomDigest()
		rnd, _ := note.RandomNoteRand()
		cm := zk.NoteCommitment(&keys.PK, v, 1, &rho, &rnd)
		h.leaves[uint64(i)] = cm
		h.found[uint64(i)] = Found{Index: uint64(i), CM: cm, Denom: "uxlcd", Note: note.Note{Value: v, Asset: 1, Rho: rho, Rand: rnd}}
	}
	_, root, _ := h.Path(0)
	p := UnshieldParams{ChainID: "c", AddressPrefix: "cosmos", Denom: "uxlcd", AssetID: 1,
		Submitter: fakeAddr(1), Recipient: fakeAddr(2), Amount: 1000, Anchor: root, Keys: keys, History: h,
		ProverPath: os.Args[0]}

	t.Setenv("FAKE_PROVER", "honest")
	res, err := BuildUnshield(p)
	if err != nil || res.Change != 300 {
		t.Fatalf("honest prover: %v %+v", err, res)
	}
	t.Setenv("FAKE_PROVER", "evil")
	if _, err := BuildUnshield(p); err == nil {
		t.Fatal("a changed amount must be refused")
	}
	p.Amount = 1301
	if _, err := BuildUnshield(p); err == nil {
		t.Fatal("overspend must be refused")
	}
}
