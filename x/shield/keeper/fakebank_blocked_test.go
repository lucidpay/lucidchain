package keeper_test

import (
	"testing"

	addresscodec "github.com/cosmos/cosmos-sdk/codec/address"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"github.com/stretchr/testify/require"

	"github.com/lucidpay/lucidchain/x/shield/types"
)

// Addresses the fake bank treats as blocked. Empty unless a test adds one.
var blockedAddrs = map[string]bool{}

func (*fakeBank) BlockedAddr(a sdk.AccAddress) bool { return blockedAddrs[string(a)] }

func TestUnshieldToBlockedAddressIsRejected(t *testing.T) {
	e := setup(t)
	_, err := e.ms.ShieldedTransfer(e.ctx, e.shieldMsg(emptyRoot(), 100)) // pool = 97
	require.NoError(t, err)

	pool := authtypes.NewModuleAddress("bonded_tokens_pool")
	blockedAddrs[string(pool)] = true
	t.Cleanup(func() { delete(blockedAddrs, string(pool)) })

	u := e.shieldMsg(emptyRoot(), 200)
	u.VPubIn, u.VPubOut, u.Fee = 0, 90, 5
	u.Recipient, err = addresscodec.NewBech32Codec("cosmos").BytesToString(pool)
	require.NoError(t, err)

	calls := e.ver.calls
	_, err = e.ms.ShieldedTransfer(e.ctx, u)
	require.ErrorIs(t, err, types.ErrInvalidRequest)
	require.ErrorContains(t, err, "blocked address")
	require.Equal(t, calls, e.ver.calls, "must be rejected before the proof is verified")
	spent, err := e.k.Nullifiers.Has(e.ctx, u.Nullifiers[0])
	require.NoError(t, err)
	require.False(t, spent)
	require.Zero(t, e.bank.bal[key(pool, denom)])
	require.NoError(t, e.k.CheckEscrow(e.ctx))

	// The same message goes through once the address is not blocked.
	delete(blockedAddrs, string(pool))
	_, err = e.ms.ShieldedTransfer(e.ctx, u)
	require.NoError(t, err)
	require.Equal(t, int64(90), e.bank.bal[key(pool, denom)])
}
