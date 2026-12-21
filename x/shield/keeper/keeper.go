package keeper

import (
	"context"
	"errors"
	"fmt"

	"cosmossdk.io/collections"
	"cosmossdk.io/core/address"
	corestore "cosmossdk.io/core/store"
	"cosmossdk.io/math"
	"github.com/cosmos/cosmos-sdk/codec"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/lucidpay/lucidchain/x/shield/types"
)

type Keeper struct {
	storeService corestore.KVStoreService
	cdc          codec.Codec
	addressCodec address.Codec
	// Address capable of executing a MsgUpdateParams message.
	// Typically, this should be the x/gov module account.
	authority []byte

	Schema collections.Schema
	Params collections.Item[types.Params]

	// Tree is the commitment tree's frontier, leaf count and root.
	Tree collections.Item[types.TreeState]
	// AnchorRoots (seq -> root) and AnchorIndex (root -> seq) hold the recent block-end roots.
	AnchorRoots collections.Map[uint64, []byte]
	AnchorIndex collections.Map[[]byte, uint64]
	AnchorSeq   collections.Sequence
	// Nullifiers is the spent set. Keys are 32-byte canonical digests.
	Nullifiers collections.KeySet[[]byte]
	// Pool is the shielded supply per denom; it must equal the escrow balance.
	Pool collections.Map[string, math.Int]

	bankKeeper types.BankKeeper
	verifier   types.Verifier

	// simSlots caps concurrent proof checks in Simulate, so RPC traffic cannot take every
	// verifier instance away from block execution. A channel, so Keeper copies share it.
	simSlots chan struct{}
}

func NewKeeper(
	storeService corestore.KVStoreService,
	cdc codec.Codec,
	addressCodec address.Codec,
	authority []byte,

	bankKeeper types.BankKeeper,
	verifier types.Verifier,
) Keeper {
	if _, err := addressCodec.BytesToString(authority); err != nil {
		panic(fmt.Sprintf("invalid authority address %s: %s", authority, err))
	}
	if verifier == nil {
		panic("x/shield: nil verifier")
	}

	sb := collections.NewSchemaBuilder(storeService)

	k := Keeper{
		storeService: storeService,
		cdc:          cdc,
		addressCodec: addressCodec,
		authority:    authority,

		bankKeeper: bankKeeper,
		verifier:   verifier,
		simSlots:   make(chan struct{}, maxSimVerifications),

		Params:      collections.NewItem(sb, types.ParamsKey, "params", codec.CollValue[types.Params](cdc)),
		Tree:        collections.NewItem(sb, types.TreeKey, "tree", codec.CollValue[types.TreeState](cdc)),
		AnchorRoots: collections.NewMap(sb, types.AnchorRootsKey, "anchor_roots", collections.Uint64Key, collections.BytesValue),
		AnchorIndex: collections.NewMap(sb, types.AnchorIndexKey, "anchor_index", collections.BytesKey, collections.Uint64Value),
		AnchorSeq:   collections.NewSequence(sb, types.AnchorSeqKey, "anchor_seq"),
		Nullifiers:  collections.NewKeySet(sb, types.NullifiersKey, "nullifiers", collections.BytesKey),
		Pool:        collections.NewMap(sb, types.PoolKey, "pool", collections.StringKey, sdk.IntValue),
	}

	schema, err := sb.Build()
	if err != nil {
		panic(err)
	}
	k.Schema = schema

	return k
}

// GetAuthority returns the module's authority.
func (k Keeper) GetAuthority() []byte {
	return k.authority
}

// poolOf returns the shielded supply of a denom (zero if it has never been used).
func (k Keeper) poolOf(ctx context.Context, denom string) (math.Int, error) {
	v, err := k.Pool.Get(ctx, denom)
	if errors.Is(err, collections.ErrNotFound) {
		return math.ZeroInt(), nil
	}
	return v, err
}

// CheckEscrow verifies, for every registered asset, that the module account holds exactly the
// shielded supply. Meant for tests, simulation and an operator-run query; it is not run per block.
func (k Keeper) CheckEscrow(ctx context.Context) error {
	params, err := k.Params.Get(ctx)
	if err != nil {
		return err
	}
	for _, a := range params.Assets {
		pool, err := k.poolOf(ctx, a.Denom)
		if err != nil {
			return err
		}
		escrow := k.bankKeeper.GetBalance(ctx, types.ModuleAddress(), a.Denom).Amount
		if !escrow.Equal(pool) {
			return fmt.Errorf("escrow invariant broken for %s: pool %s, escrow %s", a.Denom, pool, escrow)
		}
	}
	return nil
}
