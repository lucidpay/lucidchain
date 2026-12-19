package types

import (
	"cosmossdk.io/collections"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
)

const (
	// ModuleName defines the module name
	ModuleName = "shield"

	// StoreKey defines the primary module store key
	StoreKey = ModuleName

	// GovModuleName duplicates the gov module's name to avoid a dependency with x/gov.
	// It should be synced with the gov module's name if it is ever changed.
	// See: https://github.com/cosmos/cosmos-sdk/blob/v0.52.0-beta.2/x/gov/types/keys.go#L9
	GovModuleName = "gov"
)

// Store prefixes. No prefix is a prefix of another.
var (
	ParamsKey      = collections.NewPrefix("p_shield")
	TreeKey        = collections.NewPrefix("tree")
	AnchorRootsKey = collections.NewPrefix("anchor_root") // seq  -> root
	AnchorIndexKey = collections.NewPrefix("anchor_idx")  // root -> seq
	AnchorSeqKey   = collections.NewPrefix("anchor_seq")
	NullifiersKey  = collections.NewPrefix("nf")
	PoolKey        = collections.NewPrefix("pool")
)

// ModuleAddress is the escrow account: it holds every shielded coin.
func ModuleAddress() sdk.AccAddress { return authtypes.NewModuleAddress(ModuleName) }
