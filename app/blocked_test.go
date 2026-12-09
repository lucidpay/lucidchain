package app_test

import (
	"testing"

	"cosmossdk.io/depinject"
	"cosmossdk.io/log/v2"
	"github.com/stretchr/testify/require"

	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	bankkeeper "github.com/cosmos/cosmos-sdk/x/bank/keeper"

	"github.com/lucidpay/lucidchain/app"
)

func TestAllModuleAccountsBlocked(t *testing.T) {
	var bank bankkeeper.Keeper
	// CLIAppConfig is enough here: no transaction is executed.
	require.NoError(t, depinject.Inject(
		depinject.Configs(
			app.CLIAppConfig(),
			depinject.Supply(log.NewNopLogger(), simtestutil.EmptyAppOptions{}),
		),
		&bank,
	))

	require.NotEmpty(t, app.GetMaccPerms())
	for name := range app.GetMaccPerms() {
		addr := authtypes.NewModuleAddress(name)
		require.True(t, bank.BlockedAddr(addr), name)
		require.True(t, app.BlockedAddresses()[addr.String()], name)
	}
}
