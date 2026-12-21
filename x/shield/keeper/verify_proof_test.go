package keeper

import (
	"testing"

	sdk "github.com/cosmos/cosmos-sdk/types"

	prooftypes "github.com/lucidpay/lucidchain/x/proofs/types"
)

type faultVerifier struct{}

func (faultVerifier) VKID() [32]byte                { return [32]byte{} }
func (faultVerifier) Verify([]uint32, []byte) error { return prooftypes.ErrVerifierFault }

func faultServer(slots int) msgServer {
	return msgServer{Keeper: Keeper{verifier: faultVerifier{}, simSlots: make(chan struct{}, slots)}}
}

func TestFaultInSimulateDoesNotPanic(t *testing.T) {
	ms := faultServer(1)
	ctx := sdk.Context{}.WithExecMode(sdk.ExecModeSimulate)
	if ms.verifyProof(ctx, nil, nil) == nil {
		t.Fatal("want an error")
	}
	if len(ms.simSlots) != 0 {
		t.Fatal("slot not released")
	}
}

func TestFaultInFinalizePanics(t *testing.T) {
	defer func() {
		if _, ok := recover().(prooftypes.VerifierFault); !ok {
			t.Fatal("want a VerifierFault panic")
		}
	}()
	_ = faultServer(1).verifyProof(sdk.Context{}.WithExecMode(sdk.ExecModeFinalize), nil, nil)
}

func TestSimulateRefusedWhenBusy(t *testing.T) {
	ms := faultServer(0)
	if ms.verifyProof(sdk.Context{}.WithExecMode(sdk.ExecModeSimulate), nil, nil) == nil {
		t.Fatal("want busy error")
	}
}
