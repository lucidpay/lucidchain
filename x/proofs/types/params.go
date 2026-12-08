package types

import (
	"fmt"

	"cosmossdk.io/math"

	sdk "github.com/cosmos/cosmos-sdk/types"
)

const (
	// DefaultMaxProofBytes is provisional; size it from measured proofs.
	DefaultMaxProofBytes = 512 * 1024
	// MaxProofBytesCeiling stops params from exceeding what a tx can carry.
	// It leaves headroom under a 1 MiB mempool max_tx_bytes.
	MaxProofBytesCeiling = 512 * 1024
	// MaxDescriptionBytes bounds VerifierRegistration.description.
	MaxDescriptionBytes = 1024
)

// NewParams creates a new Params instance.
func NewParams() Params {
	return Params{}
}

// DefaultParams returns the default module params. The fee defaults to zero
// and the limits are placeholders: size them from your circuits.
func DefaultParams() Params {
	return Params{
		BaseVerificationFee:     math.ZeroInt(),
		MaxProofBytes:           DefaultMaxProofBytes,
		MaxPublicInputBytes:     4096,
		FeeDenom:                sdk.DefaultBondDenom,
		MaxVerificationKeyBytes: 65536,
	}
}

// Validate performs stateless validation of the params.
func (p Params) Validate() error {
	if p.BaseVerificationFee.IsNil() || p.BaseVerificationFee.IsNegative() {
		return fmt.Errorf("base_verification_fee must be non-negative")
	}
	if err := sdk.ValidateDenom(p.FeeDenom); err != nil {
		return fmt.Errorf("invalid fee_denom: %w", err)
	}
	if p.MaxProofBytes == 0 {
		return fmt.Errorf("max_proof_bytes must be positive")
	}
	if p.MaxProofBytes > MaxProofBytesCeiling {
		return fmt.Errorf("max_proof_bytes %d exceeds ceiling %d", p.MaxProofBytes, MaxProofBytesCeiling)
	}
	if p.MaxPublicInputBytes == 0 {
		return fmt.Errorf("max_public_input_bytes must be positive")
	}
	if p.MaxVerificationKeyBytes == 0 {
		return fmt.Errorf("max_verification_key_bytes must be positive")
	}
	return nil
}
