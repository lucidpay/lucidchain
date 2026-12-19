package types

import (
	"fmt"

	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/lucidpay/lucidchain/x/shield/zk"
)

const (
	// DefaultAnchorWindow is counted in block-end roots, not transactions.
	DefaultAnchorWindow uint32 = 1000
	MaxAnchorWindow     uint32 = 100_000
	MaxAssets                  = 64
	maxGas              uint64 = 1 << 40

	// PLACEHOLDERS: derive from BenchmarkPermute / BenchmarkFrontierAppend and a measured wasm
	// verification on your slowest validator before launch.
	DefaultVerifyGas uint64 = 3_000_000
	DefaultAppendGas uint64 = 200_000
)

// DefaultParams returns a default set of parameters. No asset is registered: add one at genesis.
func DefaultParams() Params {
	return Params{
		AnchorWindow: DefaultAnchorWindow,
		VerifyGas:    DefaultVerifyGas,
		AppendGas:    DefaultAppendGas,
	}
}

// AssetID returns the asset id registered for a denom.
func (p Params) AssetID(denom string) (uint32, bool) {
	for _, a := range p.Assets {
		if a.Denom == denom {
			return a.AssetId, true
		}
	}
	return 0, false
}

// Validate validates the set of params.
func (p Params) Validate() error {
	if len(p.Assets) > MaxAssets {
		return fmt.Errorf("%d assets, max %d", len(p.Assets), MaxAssets)
	}
	denoms := map[string]struct{}{}
	ids := map[uint32]struct{}{}
	for _, a := range p.Assets {
		if err := sdk.ValidateDenom(a.Denom); err != nil {
			return fmt.Errorf("asset denom %q: %w", a.Denom, err)
		}
		if a.AssetId == 0 || a.AssetId >= zk.Modulus {
			return fmt.Errorf("asset id %d for %q must be in [1, %d)", a.AssetId, a.Denom, zk.Modulus)
		}
		if _, dup := denoms[a.Denom]; dup {
			return fmt.Errorf("duplicate asset denom %q", a.Denom)
		}
		if _, dup := ids[a.AssetId]; dup {
			return fmt.Errorf("duplicate asset id %d", a.AssetId)
		}
		denoms[a.Denom], ids[a.AssetId] = struct{}{}, struct{}{}
	}
	if p.AnchorWindow < 1 || p.AnchorWindow > MaxAnchorWindow {
		return fmt.Errorf("anchor_window %d outside [1, %d]", p.AnchorWindow, MaxAnchorWindow)
	}
	if p.VerifyGas == 0 || p.VerifyGas > maxGas || p.AppendGas > maxGas {
		return fmt.Errorf("verify_gas must be in [1, 2^40] and append_gas at most 2^40")
	}
	return nil
}
