package keeper_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/lucidpay/lucidchain/x/shield/keeper"
	"github.com/lucidpay/lucidchain/x/shield/types"
)

func TestUpdateParamsAssetsAreAppendOnly(t *testing.T) {
	f := initFixture(t)
	ms := keeper.NewMsgServerImpl(f.keeper)
	authority, err := f.addressCodec.BytesToString(f.keeper.GetAuthority())
	require.NoError(t, err)

	current := types.DefaultParams()
	current.Assets = []types.Asset{{Denom: "uxlcd", AssetId: 1}}
	require.NoError(t, f.keeper.Params.Set(f.ctx, current))

	update := func(p types.Params) error {
		_, err := ms.UpdateParams(f.ctx, &types.MsgUpdateParams{Authority: authority, Params: p})
		return err
	}

	// removing a registered asset
	require.ErrorIs(t, update(types.DefaultParams()), types.ErrInvalidRequest)

	// renumbering it
	renumbered := types.DefaultParams()
	renumbered.Assets = []types.Asset{{Denom: "uxlcd", AssetId: 2}}
	require.ErrorIs(t, update(renumbered), types.ErrInvalidRequest)

	// appending a new one, keeping the old one unchanged, is allowed
	appended := types.DefaultParams()
	appended.Assets = []types.Asset{{Denom: "uxlcd", AssetId: 1}, {Denom: "uusdc", AssetId: 2}}
	require.NoError(t, update(appended))
}
