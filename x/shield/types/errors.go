package types

// DONTCOVER

import (
	"cosmossdk.io/errors"
)

// x/shield module sentinel errors
var (
	ErrInvalidSigner  = errors.Register(ModuleName, 1100, "expected gov account as only signer for proposal message")
	ErrInvalidRequest = errors.Register(ModuleName, 1101, "invalid request")
	ErrUnknownDenom   = errors.Register(ModuleName, 1102, "denom is not a registered shielded asset")
	ErrUnknownAnchor  = errors.Register(ModuleName, 1103, "anchor is not a recent note-tree root")
	ErrNullifierSpent = errors.Register(ModuleName, 1104, "nullifier already spent")
	ErrProofRejected  = errors.Register(ModuleName, 1105, "shield proof rejected")
	ErrTreeFull       = errors.Register(ModuleName, 1106, "note commitment tree is full")
	ErrPoolUnderflow  = errors.Register(ModuleName, 1107, "transparent outflow exceeds the shielded pool")
)
