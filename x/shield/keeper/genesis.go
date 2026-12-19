package keeper

import (
	"context"
	"fmt"

	"cosmossdk.io/math"

	"github.com/lucidpay/lucidchain/x/shield/types"
)

// InitGenesis initializes the module's state from a provided genesis state. Bank genesis runs
// before this module (see InitGenesis order in app_config.go), so the escrow balance is known.
func (k Keeper) InitGenesis(ctx context.Context, gs types.GenesisState) error {
	if err := gs.Validate(); err != nil {
		return err
	}
	if err := k.Params.Set(ctx, gs.Params); err != nil {
		return err
	}
	if err := k.Tree.Set(ctx, gs.Tree); err != nil {
		return err
	}
	for _, a := range gs.Anchors {
		if err := k.AnchorRoots.Set(ctx, a.Seq, a.Root); err != nil {
			return err
		}
		if err := k.AnchorIndex.Set(ctx, a.Root, a.Seq); err != nil {
			return err
		}
	}
	if err := k.AnchorSeq.Set(ctx, gs.Anchors[len(gs.Anchors)-1].Seq+1); err != nil {
		return err
	}
	for _, nf := range gs.Nullifiers {
		if err := k.Nullifiers.Set(ctx, nf); err != nil {
			return err
		}
	}
	for _, p := range gs.Pool {
		escrow := k.bankKeeper.GetBalance(ctx, types.ModuleAddress(), p.Denom).Amount
		if !escrow.Equal(p.Amount) {
			return fmt.Errorf("genesis pool for %s is %s but the escrow account holds %s", p.Denom, p.Amount, escrow)
		}
		if err := k.Pool.Set(ctx, p.Denom, p.Amount); err != nil {
			return err
		}
	}
	return nil
}

// ExportGenesis returns the module's exported genesis.
func (k Keeper) ExportGenesis(ctx context.Context) (*types.GenesisState, error) {
	var err error
	gs := &types.GenesisState{}
	if gs.Params, err = k.Params.Get(ctx); err != nil {
		return nil, err
	}
	if gs.Tree, err = k.Tree.Get(ctx); err != nil {
		return nil, err
	}
	if err = k.AnchorRoots.Walk(ctx, nil, func(seq uint64, root []byte) (bool, error) {
		gs.Anchors = append(gs.Anchors, types.Anchor{Seq: seq, Root: root})
		return false, nil
	}); err != nil {
		return nil, err
	}
	if err = k.Nullifiers.Walk(ctx, nil, func(nf []byte) (bool, error) {
		gs.Nullifiers = append(gs.Nullifiers, nf)
		return false, nil
	}); err != nil {
		return nil, err
	}
	if err = k.Pool.Walk(ctx, nil, func(denom string, amt math.Int) (bool, error) {
		gs.Pool = append(gs.Pool, types.PoolEntry{Denom: denom, Amount: amt})
		return false, nil
	}); err != nil {
		return nil, err
	}
	return gs, nil
}
