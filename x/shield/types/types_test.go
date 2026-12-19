package types_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/lucidpay/lucidchain/x/shield/types"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

func dig(seed uint32) []byte {
	var d zk.Digest
	for i := range d {
		d[i] = seed*10 + uint32(i)
	}
	return types.DigestToBytes(d)
}

func ct(fill byte) []byte { return bytes.Repeat([]byte{fill}, types.CiphertextBytes) }

func validMsg() *types.MsgShieldedTransfer {
	return &types.MsgShieldedTransfer{
		Submitter:   "cosmos1submitter",
		Denom:       "ulucid",
		Anchor:      dig(1),
		Nullifiers:  [][]byte{dig(2), dig(3)},
		CmOut:       [][]byte{dig(4), dig(5)},
		VPubIn:      100,
		Fee:         3,
		Ciphertexts: [][]byte{ct(1), ct(2)},
		Proof:       []byte{1, 2, 3},
	}
}

func TestDigestBytes(t *testing.T) {
	d := zk.Digest{1, 2, 3, 4, 5, 6, 7, 8}
	got, err := types.DigestFromBytes(types.DigestToBytes(d))
	require.NoError(t, err)
	require.Equal(t, d, got)

	_, err = types.DigestFromBytes(make([]byte, 31))
	require.Error(t, err)
	nc := types.DigestToBytes(d)
	nc[0], nc[1], nc[2], nc[3] = 0x01, 0x00, 0x00, 0x78 // 0x78000001 == modulus
	_, err = types.DigestFromBytes(nc)
	require.Error(t, err, "the modulus itself is not canonical")
}

func TestValidateBasic(t *testing.T) {
	require.NoError(t, validMsg().ValidateBasic())

	cases := map[string]func(m *types.MsgShieldedTransfer){
		"no submitter":      func(m *types.MsgShieldedTransfer) { m.Submitter = "" },
		"bad denom":         func(m *types.MsgShieldedTransfer) { m.Denom = "!" },
		"recipient w/o out": func(m *types.MsgShieldedTransfer) { m.Recipient = "cosmos1x" },
		"out w/o recipient": func(m *types.MsgShieldedTransfer) { m.VPubIn, m.VPubOut = 0, 5 },
		"both flows":        func(m *types.MsgShieldedTransfer) { m.VPubOut, m.Recipient = 5, "cosmos1x" },
		"dup nullifier":     func(m *types.MsgShieldedTransfer) { m.Nullifiers[1] = m.Nullifiers[0] },
		"dup commitment":    func(m *types.MsgShieldedTransfer) { m.CmOut[1] = m.CmOut[0] },
		"one nullifier":     func(m *types.MsgShieldedTransfer) { m.Nullifiers = m.Nullifiers[:1] },
		"one ciphertext":    func(m *types.MsgShieldedTransfer) { m.Ciphertexts = m.Ciphertexts[:1] },
		"short anchor":      func(m *types.MsgShieldedTransfer) { m.Anchor = m.Anchor[:31] },
		"big ciphertext":    func(m *types.MsgShieldedTransfer) { m.Ciphertexts[0] = make([]byte, types.CiphertextBytes+1) },
		"short ciphertext":  func(m *types.MsgShieldedTransfer) { m.Ciphertexts[1] = make([]byte, types.CiphertextBytes-1) },
		"empty ciphertext":  func(m *types.MsgShieldedTransfer) { m.Ciphertexts[0] = nil },
		"empty proof":       func(m *types.MsgShieldedTransfer) { m.Proof = nil },
		"oversize proof":    func(m *types.MsgShieldedTransfer) { m.Proof = make([]byte, types.MaxProofBytes+1) },
	}
	for name, mut := range cases {
		m := validMsg()
		mut(m)
		err := m.ValidateBasic()
		require.ErrorIs(t, err, types.ErrInvalidRequest, name)
	}
}

func TestStatementLayout(t *testing.T) {
	var binding [32]byte
	binding[31] = 0x2a
	st, err := validMsg().Statement(7, binding)
	require.NoError(t, err)
	v := st.Values()
	require.Len(t, v, zk.NumPublicVals)
	require.Equal(t, uint32(0x2a), v[0], "binding limb 0 is the last two bytes")
	require.Equal(t, uint32(7), v[zk.PVAsset])
	require.Equal(t, uint32(100), v[zk.PVVIn])
	require.Equal(t, uint32(3), v[zk.PVFee])
}

func TestParams(t *testing.T) {
	require.NoError(t, types.DefaultParams().Validate())

	p := types.DefaultParams()
	p.Assets = []types.Asset{{Denom: "ulucid", AssetId: 1}, {Denom: "uusdc", AssetId: 2}}
	require.NoError(t, p.Validate())
	id, ok := p.AssetID("uusdc")
	require.True(t, ok)
	require.Equal(t, uint32(2), id)

	bad := map[string]func(p *types.Params){
		"zero id":      func(p *types.Params) { p.Assets[0].AssetId = 0 },
		"id>=modulus":  func(p *types.Params) { p.Assets[0].AssetId = zk.Modulus },
		"dup id":       func(p *types.Params) { p.Assets[1].AssetId = 1 },
		"dup denom":    func(p *types.Params) { p.Assets[1].Denom = "ulucid" },
		"window 0":     func(p *types.Params) { p.AnchorWindow = 0 },
		"window huge":  func(p *types.Params) { p.AnchorWindow = types.MaxAnchorWindow + 1 },
		"no verifygas": func(p *types.Params) { p.VerifyGas = 0 },
	}
	for name, mut := range bad {
		q := types.DefaultParams()
		q.Assets = []types.Asset{{Denom: "ulucid", AssetId: 1}, {Denom: "uusdc", AssetId: 2}}
		mut(&q)
		require.Error(t, q.Validate(), name)
	}
}

func TestGenesis(t *testing.T) {
	require.NoError(t, types.DefaultGenesis().Validate())

	g := types.DefaultGenesis()
	g.Tree.Root = dig(9)
	require.Error(t, g.Validate(), "empty tree must have the empty root")

	g = types.DefaultGenesis()
	g.Anchors = nil
	require.Error(t, g.Validate())

	g = types.DefaultGenesis()
	g.Nullifiers = [][]byte{dig(1), dig(1)}
	require.Error(t, g.Validate())

	g = types.DefaultGenesis()
	g.Pool = []types.PoolEntry{{Denom: "unknown"}}
	require.Error(t, g.Validate(), "pool denom must be a registered asset")
}

func TestTreeStateRoundTripAndContinue(t *testing.T) {
	var f zk.Frontier
	var root zk.Digest
	for i := uint32(0); i < 5; i++ {
		var d zk.Digest
		d[0] = i + 1
		_, root, _ = f.Append(d)
	}
	ts := types.TreeStateFromFrontier(f, root)
	f2, root2, err := types.FrontierFromTreeState(ts)
	require.NoError(t, err)
	require.Equal(t, root, root2)

	var d zk.Digest
	d[0] = 99
	_, ra, _ := f.Append(d)
	_, rb, _ := f2.Append(d)
	require.Equal(t, ra, rb, "a stored-and-reloaded frontier must keep producing the same roots")

	ts.Filled = ts.Filled[:31]
	_, _, err = types.FrontierFromTreeState(ts)
	require.Error(t, err)
	require.True(t, bytes.Equal(types.EmptyTreeState().Root, types.DigestToBytes(zk.EmptyRoot())))
}
