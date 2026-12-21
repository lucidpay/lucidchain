package keeper

import (
	"errors"

	errorsmod "cosmossdk.io/errors"
	sdk "github.com/cosmos/cosmos-sdk/types"

	prooftypes "github.com/lucidpay/lucidchain/x/proofs/types"
	"github.com/lucidpay/lucidchain/x/shield/types"
)

// maxSimVerifications must stay below ShieldPQConfig.MaxInstances (4 in app.go).
const maxSimVerifications = 2

// verifyProof runs the verifier. During execution a verifier fault panics and halts the node.
// During Simulate it is only an error, and excess requests are refused instead of queued.
func (ms msgServer) verifyProof(ctx sdk.Context, values []uint32, proof []byte) error {
	simulating := ctx.ExecMode() == sdk.ExecModeSimulate
	if simulating {
		select {
		case ms.simSlots <- struct{}{}:
			defer func() { <-ms.simSlots }()
		default:
			return errorsmod.Wrap(types.ErrInvalidRequest, "verifier busy, retry")
		}
	}
	err := ms.verifier.Verify(values, proof)
	if err == nil {
		return nil
	}
	if errors.Is(err, prooftypes.ErrVerifierFault) && !simulating {
		panic(prooftypes.VerifierFault{Op: "shield.verify", Err: err})
	}
	return errorsmod.Wrap(types.ErrProofRejected, err.Error())
}
