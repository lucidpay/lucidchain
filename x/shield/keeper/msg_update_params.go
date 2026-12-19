package keeper

import (
	"bytes"
	"context"

	errorsmod "cosmossdk.io/errors"

	"github.com/lucidpay/lucidchain/x/shield/types"
)

// UpdateParams replaces the parameters. Assets are append-only: removing or renumbering one would
// strand every note of that asset and break the escrow invariant.
func (k msgServer) UpdateParams(ctx context.Context, req *types.MsgUpdateParams) (*types.MsgUpdateParamsResponse, error) {
	authority, err := k.addressCodec.StringToBytes(req.Authority)
	if err != nil {
		return nil, errorsmod.Wrap(err, "invalid authority address")
	}
	if !bytes.Equal(k.GetAuthority(), authority) {
		expected, _ := k.addressCodec.BytesToString(k.GetAuthority())
		return nil, errorsmod.Wrapf(types.ErrInvalidSigner, "invalid authority; expected %s, got %s", expected, req.Authority)
	}
	if err := req.Params.Validate(); err != nil {
		return nil, errorsmod.Wrap(types.ErrInvalidRequest, err.Error())
	}
	old, err := k.Params.Get(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range old.Assets {
		if id, ok := req.Params.AssetID(a.Denom); !ok || id != a.AssetId {
			return nil, errorsmod.Wrapf(types.ErrInvalidRequest, "asset %q (id %d) may not be removed or renumbered", a.Denom, a.AssetId)
		}
	}
	if err := k.Params.Set(ctx, req.Params); err != nil {
		return nil, err
	}
	return &types.MsgUpdateParamsResponse{}, nil
}
