package keeper_test

// NOTE: written against the SDK test helpers as of v0.50-0.53 (testutil.DefaultContextWithDB,
// codectestutil, runtime.NewKVStoreService). I could not compile or run it here; if v0.55 moved an
// import path, only the setup() function needs touching.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"cosmossdk.io/core/address"
	moduletestutil "github.com/cosmos/cosmos-sdk/types/module/testutil"
	module "github.com/lucidpay/lucidchain/x/shield/module"

	"cosmossdk.io/math"
	"github.com/cosmos/cosmos-sdk/codec"
	addresscodec "github.com/cosmos/cosmos-sdk/codec/address"
	codectestutil "github.com/cosmos/cosmos-sdk/codec/testutil"
	"github.com/cosmos/cosmos-sdk/runtime"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	"github.com/cosmos/cosmos-sdk/testutil"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"github.com/stretchr/testify/require"

	prooftypes "github.com/lucidpay/lucidchain/x/proofs/types"
	"github.com/lucidpay/lucidchain/x/shield/keeper"
	"github.com/lucidpay/lucidchain/x/shield/types"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

const denom = "ulucid"

var vkid = [32]byte{0xa6, 0xf6, 0xfb, 0x50}

// ---- fakes ----

type fakeBank struct{ bal map[string]int64 } // hex(addr)|denom -> amount

func key(a sdk.AccAddress, d string) string { return hex.EncodeToString(a) + "|" + d }

func (b *fakeBank) move(from, to sdk.AccAddress, amt sdk.Coins) error {
	for _, c := range amt {
		if b.bal[key(from, c.Denom)] < c.Amount.Int64() {
			return errors.New("insufficient funds")
		}
		b.bal[key(from, c.Denom)] -= c.Amount.Int64()
		b.bal[key(to, c.Denom)] += c.Amount.Int64()
	}
	return nil
}
func (b *fakeBank) SendCoinsFromAccountToModule(_ context.Context, s sdk.AccAddress, m string, amt sdk.Coins) error {
	return b.move(s, authtypes.NewModuleAddress(m), amt)
}
func (b *fakeBank) SendCoinsFromModuleToAccount(_ context.Context, m string, r sdk.AccAddress, amt sdk.Coins) error {
	return b.move(authtypes.NewModuleAddress(m), r, amt)
}
func (b *fakeBank) GetBalance(_ context.Context, a sdk.AccAddress, d string) sdk.Coin {
	return sdk.NewCoin(d, math.NewInt(b.bal[key(a, d)]))
}

type fakeVerifier struct {
	err    error
	calls  int
	values []uint32
}

func (f *fakeVerifier) VKID() [32]byte { return vkid }
func (f *fakeVerifier) Verify(v []uint32, _ []byte) error {
	f.calls++
	f.values = v
	return f.err
}

// ---- setup ----

type env struct {
	k         keeper.Keeper
	ctx       sdk.Context
	ms        types.MsgServer
	bank      *fakeBank
	ver       *fakeVerifier
	submitter sdk.AccAddress
	subStr    string
	rcptStr   string
}

func setup(t *testing.T) *env {
	t.Helper()
	storeKey := storetypes.NewKVStoreKey(types.StoreKey)
	tc := testutil.DefaultContextWithDB(t, storeKey, storetypes.NewTransientStoreKey("transient_test"))
	ctx := tc.Ctx.WithChainID("lucid-test-1").WithEventManager(sdk.NewEventManager())

	ir := codectestutil.CodecOptions{}.NewInterfaceRegistry()
	types.RegisterInterfaces(ir)
	cdc := codec.NewProtoCodec(ir)
	ac := addresscodec.NewBech32Codec("cosmos")

	submitter := sdk.AccAddress(bytes.Repeat([]byte{1}, 20))
	rcpt := sdk.AccAddress(bytes.Repeat([]byte{2}, 20))
	subStr, _ := ac.BytesToString(submitter)
	rcptStr, _ := ac.BytesToString(rcpt)

	bank := &fakeBank{bal: map[string]int64{key(submitter, denom): 1000}}
	ver := &fakeVerifier{}
	k := keeper.NewKeeper(runtime.NewKVStoreService(storeKey), cdc, ac, authtypes.NewModuleAddress("gov"), bank, ver)

	gs := types.DefaultGenesis()
	gs.Params.Assets = []types.Asset{{Denom: denom, AssetId: 1}}
	require.NoError(t, k.InitGenesis(ctx, *gs))
	return &env{k: k, ctx: ctx, ms: keeper.NewMsgServerImpl(k), bank: bank, ver: ver, submitter: submitter, subStr: subStr, rcptStr: rcptStr}
}

func dig(seed uint32) []byte {
	var d zk.Digest
	for i := range d {
		d[i] = seed*10 + uint32(i)
	}
	return types.DigestToBytes(d)
}

// shield: 100 in, 3 fee, so 97 enters the pool.
func (e *env) shieldMsg(anchor []byte, seed uint32) *types.MsgShieldedTransfer {
	return &types.MsgShieldedTransfer{
		Submitter: e.subStr, Denom: denom, Anchor: anchor,
		Nullifiers: [][]byte{dig(seed), dig(seed + 1)}, CmOut: [][]byte{dig(seed + 2), dig(seed + 3)},
		VPubIn: 100, Fee: 3, Ciphertexts: [][]byte{ct(7), ct(8)}, Proof: []byte{1, 2, 3},
	}
}

func ct(fill byte) []byte { return bytes.Repeat([]byte{fill}, types.CiphertextBytes) }

func emptyRoot() []byte { return types.DigestToBytes(zk.EmptyRoot()) }

// ---- tests ----

func TestShieldHappyPath(t *testing.T) {
	e := setup(t)
	msg := e.shieldMsg(emptyRoot(), 100)
	resp, err := e.ms.ShieldedTransfer(e.ctx, msg)
	require.NoError(t, err)
	require.Equal(t, uint64(0), resp.FirstLeafIndex)

	// the verifier saw exactly the chain-derived statement, binding included
	binding := zk.ComputeBinding(zk.BindingFields{ChainID: "lucid-test-1", VKID: vkid, Denom: denom,
		Submitter: e.submitter, Ciphertexts: msg.Ciphertexts})
	want := zk.BindingToLimbs(binding)
	require.Equal(t, want[:], e.ver.values[:zk.BindingLimbs])
	require.Equal(t, uint32(1), e.ver.values[zk.PVAsset])

	ts, err := e.k.Tree.Get(e.ctx)
	require.NoError(t, err)
	require.Equal(t, uint64(2), ts.Next)
	require.Equal(t, resp.Root, ts.Root)

	for _, nf := range msg.Nullifiers {
		spent, _ := e.k.Nullifiers.Has(e.ctx, nf)
		require.True(t, spent)
	}
	// submitter paid 100, got 3 back; escrow holds 97 = pool
	require.Equal(t, int64(903), e.bank.bal[key(e.submitter, denom)])
	require.NoError(t, e.k.CheckEscrow(e.ctx))

	// the new root becomes an anchor only at the end of the block
	known, _ := e.k.AnchorIndex.Has(e.ctx, resp.Root)
	require.False(t, known)
	require.NoError(t, e.k.EndBlocker(e.ctx))
	known, _ = e.k.AnchorIndex.Has(e.ctx, resp.Root)
	require.True(t, known)
}

func TestDoubleSpendUnknownAnchorAndRejectedProof(t *testing.T) {
	e := setup(t)
	msg := e.shieldMsg(emptyRoot(), 100)
	_, err := e.ms.ShieldedTransfer(e.ctx, msg)
	require.NoError(t, err)

	calls := e.ver.calls
	again := e.shieldMsg(emptyRoot(), 100) // same nullifiers
	_, err = e.ms.ShieldedTransfer(e.ctx, again)
	require.ErrorIs(t, err, types.ErrNullifierSpent)
	require.Equal(t, calls, e.ver.calls, "a spent nullifier must be rejected before the proof is verified")

	_, err = e.ms.ShieldedTransfer(e.ctx, e.shieldMsg(dig(77), 200))
	require.ErrorIs(t, err, types.ErrUnknownAnchor)
	require.Equal(t, calls, e.ver.calls)

	e.ver.err = errors.New("proof is invalid")
	next := e.shieldMsg(emptyRoot(), 300)
	_, err = e.ms.ShieldedTransfer(e.ctx, next)
	require.ErrorIs(t, err, types.ErrProofRejected)
	spent, _ := e.k.Nullifiers.Has(e.ctx, next.Nullifiers[0])
	require.False(t, spent, "a rejected proof must not spend anything")
}

func TestVerifierFaultPanicsAndIsNeverAVerdict(t *testing.T) {
	e := setup(t)
	e.ver.err = errors.Join(prooftypes.ErrVerifierFault, errors.New("wasm trapped"))
	defer func() {
		r := recover()
		f, ok := r.(prooftypes.VerifierFault)
		require.True(t, ok, "must panic with VerifierFault, got %v", r)
		require.Equal(t, "shield.verify", f.Op)
	}()
	_, _ = e.ms.ShieldedTransfer(e.ctx, e.shieldMsg(emptyRoot(), 100))
	t.Fatal("a verifier fault returned instead of panicking")
}

func TestUnknownDenomAndPoolUnderflow(t *testing.T) {
	e := setup(t)
	m := e.shieldMsg(emptyRoot(), 100)
	m.Denom = "uother"
	_, err := e.ms.ShieldedTransfer(e.ctx, m)
	require.ErrorIs(t, err, types.ErrUnknownDenom)

	// unshield 50 from an empty pool
	u := e.shieldMsg(emptyRoot(), 100)
	u.VPubIn, u.VPubOut, u.Recipient = 0, 50, e.rcptStr
	_, err = e.ms.ShieldedTransfer(e.ctx, u)
	require.ErrorIs(t, err, types.ErrPoolUnderflow)
}

func TestUnshieldPaysRecipientAndFee(t *testing.T) {
	e := setup(t)
	_, err := e.ms.ShieldedTransfer(e.ctx, e.shieldMsg(emptyRoot(), 100)) // pool = 97
	require.NoError(t, err)
	u := e.shieldMsg(emptyRoot(), 200)
	u.VPubIn, u.VPubOut, u.Fee, u.Recipient = 0, 90, 5, e.rcptStr
	_, err = e.ms.ShieldedTransfer(e.ctx, u)
	require.NoError(t, err)
	rcpt := sdk.AccAddress(bytes.Repeat([]byte{2}, 20))
	require.Equal(t, int64(90), e.bank.bal[key(rcpt, denom)])
	pool, _ := e.k.Pool.Get(e.ctx, denom)
	require.Equal(t, int64(2), pool.Int64())
	require.NoError(t, e.k.CheckEscrow(e.ctx))
}

func TestAnchorWindowPrunes(t *testing.T) {
	e := setup(t)
	p, _ := e.k.Params.Get(e.ctx)
	p.AnchorWindow = 2
	require.NoError(t, e.k.Params.Set(e.ctx, p))

	anchor := emptyRoot()
	var roots [][]byte
	for i := uint32(0); i < 3; i++ {
		resp, err := e.ms.ShieldedTransfer(e.ctx, e.shieldMsg(anchor, 100+10*i))
		require.NoError(t, err)
		require.NoError(t, e.k.EndBlocker(e.ctx))
		roots = append(roots, resp.Root)
		anchor = resp.Root // always spend against the newest anchor
	}
	has := func(r []byte) bool { ok, _ := e.k.AnchorIndex.Has(e.ctx, r); return ok }
	require.False(t, has(emptyRoot()), "genesis anchor is outside a window of 2")
	require.False(t, has(roots[0]))
	require.True(t, has(roots[1]) && has(roots[2]))
}

func TestGenesisRoundTrip(t *testing.T) {
	e := setup(t)
	_, err := e.ms.ShieldedTransfer(e.ctx, e.shieldMsg(emptyRoot(), 100))
	require.NoError(t, err)
	require.NoError(t, e.k.EndBlocker(e.ctx))

	gs, err := e.k.ExportGenesis(e.ctx)
	require.NoError(t, err)
	require.NoError(t, gs.Validate())
	require.Len(t, gs.Nullifiers, 2)
	require.Len(t, gs.Anchors, 2)

	e2 := setup(t)
	e2.bank.bal[key(types.ModuleAddress(), denom)] = 97 // bank genesis comes first
	require.NoError(t, e2.k.InitGenesis(e2.ctx, *gs))
	require.NoError(t, e2.k.CheckEscrow(e2.ctx))

	e3 := setup(t)
	e3.bank.bal[key(types.ModuleAddress(), denom)] = 1
	require.Error(t, e3.k.InitGenesis(e3.ctx, *gs))
}

type fixture struct {
	ctx          context.Context
	keeper       keeper.Keeper
	addressCodec address.Codec
}

func initFixture(t *testing.T) *fixture {
	t.Helper()

	encCfg := moduletestutil.MakeTestEncodingConfig(module.AppModule{})
	addressCodec := addresscodec.NewBech32Codec(sdk.GetConfig().GetBech32AccountAddrPrefix())
	storeKey := storetypes.NewKVStoreKey(types.StoreKey)

	storeService := runtime.NewKVStoreService(storeKey)
	ctx := testutil.DefaultContextWithDB(t, storeKey, storetypes.NewTransientStoreKey("transient_test")).Ctx
	submitter := sdk.AccAddress(bytes.Repeat([]byte{1}, 20))
	authority := authtypes.NewModuleAddress(types.GovModuleName)
	bank := &fakeBank{bal: map[string]int64{key(submitter, denom): 1000}}
	verifier := &fakeVerifier{}

	k := keeper.NewKeeper(
		storeService,
		encCfg.Codec,
		addressCodec,
		authority,
		bank,
		verifier,
	)

	// Initialize params
	if err := k.Params.Set(ctx, types.DefaultParams()); err != nil {
		t.Fatalf("failed to set params: %v", err)
	}

	return &fixture{
		ctx:          ctx,
		keeper:       k,
		addressCodec: addressCodec,
	}
}
