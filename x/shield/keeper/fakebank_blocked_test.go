package keeper_test

import sdk "github.com/cosmos/cosmos-sdk/types"

// Nothing is blocked by default.
func (*fakeBank) BlockedAddr(sdk.AccAddress) bool { return false }
