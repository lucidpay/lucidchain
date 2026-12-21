package keeper

import (
	"context"
	"encoding/hex"
	"strconv"

	errorsmod "cosmossdk.io/errors"
	"cosmossdk.io/math"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/lucidpay/lucidchain/x/shield/types"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// ShieldedTransfer handles shield, private transfer and unshield (one circuit).
//
// Order matters: every cheap deterministic rejection comes before the proof is touched, gas is
// charged before verification, and nothing is written until the proof has verified. A verifier
// FAULT during execution is never an error return (Simulate is the exception): it panics with prooftypes.VerifierFault, which the app's
// FaultRecoveryHandler turns into a node halt, so no validator ever records a verdict that
// another one would not.
func (ms msgServer) ShieldedTransfer(goCtx context.Context, msg *types.MsgShieldedTransfer) (*types.MsgShieldedTransferResponse, error) {
	ctx := sdk.UnwrapSDKContext(goCtx)

	if err := msg.ValidateBasic(); err != nil {
		return nil, err
	}
	submitter, err := ms.addressCodec.StringToBytes(msg.Submitter)
	if err != nil {
		return nil, errorsmod.Wrapf(types.ErrInvalidRequest, "submitter: %s", err)
	}
	var recipient []byte
	if msg.Recipient != "" {
		if recipient, err = ms.addressCodec.StringToBytes(msg.Recipient); err != nil {
			return nil, errorsmod.Wrapf(types.ErrInvalidRequest, "recipient: %s", err)
		}
		// SendCoinsFromModuleToAccount does not consult the blocklist, so check it here.
		if ms.bankKeeper.BlockedAddr(recipient) {
			return nil, errorsmod.Wrap(types.ErrInvalidRequest, "recipient is a blocked address")
		}
	}

	params, err := ms.Params.Get(ctx)
	if err != nil {
		return nil, err
	}
	assetID, ok := params.AssetID(msg.Denom)
	if !ok {
		return nil, errorsmod.Wrap(types.ErrUnknownDenom, msg.Denom)
	}

	// The binding is computed here, never accepted: it ties the proof to this chain, this
	// verifier, this asset, this submitter and recipient and exactly these ciphertexts.
	binding := zk.ComputeBinding(zk.BindingFields{
		ChainID:     ctx.ChainID(),
		VKID:        ms.verifier.VKID(),
		Denom:       msg.Denom,
		Submitter:   submitter,
		Recipient:   recipient,
		Ciphertexts: msg.Ciphertexts,
	})
	st, err := msg.Statement(assetID, binding)
	if err != nil {
		return nil, err
	}

	// Anchor: the proof only says "this root"; the chain says whether it is a root it accepted.
	known, err := ms.AnchorIndex.Has(ctx, types.DigestToBytes(st.Anchor))
	if err != nil {
		return nil, err
	}
	if !known {
		return nil, types.ErrUnknownAnchor
	}

	// Nullifiers: the verifier only catches duplicates inside one transaction.
	for _, nf := range st.Nullifiers {
		spent, err := ms.Nullifiers.Has(ctx, types.DigestToBytes(nf))
		if err != nil {
			return nil, err
		}
		if spent {
			return nil, errorsmod.Wrap(types.ErrNullifierSpent, hex.EncodeToString(types.DigestToBytes(nf)))
		}
	}

	ts, err := ms.Tree.Get(ctx)
	if err != nil {
		return nil, err
	}
	frontier, _, err := types.FrontierFromTreeState(ts)
	if err != nil {
		return nil, err
	}
	if frontier.Next+zk.NOut > uint64(1)<<zk.TreeDepth {
		return nil, types.ErrTreeFull
	}

	// Transparent side: net change of the pool, computed before any work is done.
	pool, err := ms.poolOf(ctx, msg.Denom)
	if err != nil {
		return nil, err
	}
	vIn := math.NewIntFromUint64(st.VPubIn)
	vOut := math.NewIntFromUint64(st.VPubOut)
	fee := math.NewIntFromUint64(st.Fee)
	newPool := pool.Add(vIn).Sub(vOut).Sub(fee)
	if newPool.IsNegative() {
		return nil, types.ErrPoolUnderflow
	}

	// Fixed cost: the proof shape is fixed, so this is a constant, not a function of the input.
	ctx.GasMeter().ConsumeGas(params.VerifyGas+zk.NOut*params.AppendGas, "shield: verify proof and append leaves")

	if err := ms.verifyProof(ctx, st.Values(), msg.Proof); err != nil {
		return nil, err
	}

	// ---- from here on, only state changes ----

	for _, nf := range st.Nullifiers {
		if err := ms.Nullifiers.Set(ctx, types.DigestToBytes(nf)); err != nil {
			return nil, err
		}
	}

	var first uint64
	var root zk.Digest
	for j, cm := range st.CmOut {
		idx, r, ok := frontier.Append(cm)
		if !ok {
			return nil, types.ErrTreeFull
		}
		if j == 0 {
			first = idx
		}
		root = r
		ctx.EventManager().EmitEvent(sdk.NewEvent("shield_note",
			sdk.NewAttribute("commitment", hex.EncodeToString(types.DigestToBytes(cm))),
			sdk.NewAttribute("index", strconv.FormatUint(idx, 10)),
			sdk.NewAttribute("ciphertext", hex.EncodeToString(msg.Ciphertexts[j])),
			sdk.NewAttribute("denom", msg.Denom),
		))
	}
	if err := ms.Tree.Set(ctx, types.TreeStateFromFrontier(frontier, root)); err != nil {
		return nil, err
	}

	coins := func(a math.Int) sdk.Coins { return sdk.NewCoins(sdk.NewCoin(msg.Denom, a)) }
	if st.VPubIn > 0 {
		if err := ms.bankKeeper.SendCoinsFromAccountToModule(ctx, submitter, types.ModuleName, coins(vIn)); err != nil {
			return nil, err
		}
	}
	if st.VPubOut > 0 {
		if err := ms.bankKeeper.SendCoinsFromModuleToAccount(ctx, types.ModuleName, recipient, coins(vOut)); err != nil {
			return nil, err
		}
	}
	if st.Fee > 0 {
		if err := ms.bankKeeper.SendCoinsFromModuleToAccount(ctx, types.ModuleName, submitter, coins(fee)); err != nil {
			return nil, err
		}
	}
	if err := ms.Pool.Set(ctx, msg.Denom, newPool); err != nil {
		return nil, err
	}

	ctx.EventManager().EmitEvent(sdk.NewEvent("shield_transfer",
		sdk.NewAttribute("denom", msg.Denom),
		sdk.NewAttribute("anchor", hex.EncodeToString(types.DigestToBytes(st.Anchor))),
		sdk.NewAttribute("nullifier_0", hex.EncodeToString(types.DigestToBytes(st.Nullifiers[0]))),
		sdk.NewAttribute("nullifier_1", hex.EncodeToString(types.DigestToBytes(st.Nullifiers[1]))),
		sdk.NewAttribute("v_pub_in", strconv.FormatUint(st.VPubIn, 10)),
		sdk.NewAttribute("v_pub_out", strconv.FormatUint(st.VPubOut, 10)),
		sdk.NewAttribute("fee", strconv.FormatUint(st.Fee, 10)),
		sdk.NewAttribute("root", hex.EncodeToString(types.DigestToBytes(root))),
	))

	return &types.MsgShieldedTransferResponse{FirstLeafIndex: first, Root: types.DigestToBytes(root)}, nil
}
