package types

import (
	errorsmod "cosmossdk.io/errors"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/lucidpay/lucidchain/x/shield/zk"
)

const (
	// MaxCiphertextBytes bounds one note payload. PLACEHOLDER: size it to your wallet's payload.
	MaxCiphertextBytes = 1024
	// MaxProofBytes must equal verifiers.PQWireMaxProofBytes (the guest's cap).
	MaxProofBytes = 512 * 1024
)

// ValidateBasic is stateless: it enforces shapes, canonical encodings and every rule of
// zk.ParseStatement (duplicate nullifiers/commitments, both public flows, amount limbs).
// Address syntax is checked in the handler, with the keeper's address codec.
func (m *MsgShieldedTransfer) ValidateBasic() error {
	_, err := m.Statement(0, [32]byte{})
	return err
}

// Statement builds and fully validates the public statement for this message, given the asset id
// registered for its denom and the binding hash the chain computed. Nothing in it is taken on
// trust from the submitter beyond the typed fields.
func (m *MsgShieldedTransfer) Statement(asset uint32, binding [32]byte) (*zk.Statement, error) {
	bad := func(format string, a ...any) (*zk.Statement, error) {
		return nil, errorsmod.Wrapf(ErrInvalidRequest, format, a...)
	}
	if m.Submitter == "" {
		return bad("submitter is required")
	}
	if err := sdk.ValidateDenom(m.Denom); err != nil {
		return bad("denom: %s", err)
	}
	if (m.VPubOut == 0) != (m.Recipient == "") {
		return bad("recipient must be set exactly when v_pub_out is nonzero")
	}
	if len(m.Nullifiers) != zk.NIn || len(m.CmOut) != zk.NOut || len(m.Ciphertexts) != zk.NOut {
		return bad("need %d nullifiers, %d output commitments and %d ciphertexts, got %d, %d, %d",
			zk.NIn, zk.NOut, zk.NOut, len(m.Nullifiers), len(m.CmOut), len(m.Ciphertexts))
	}
	for i, c := range m.Ciphertexts {
		if len(c) > MaxCiphertextBytes {
			return bad("ciphertext %d is %d bytes, max %d", i, len(c), MaxCiphertextBytes)
		}
	}
	if len(m.Proof) == 0 || len(m.Proof) > MaxProofBytes {
		return bad("proof is %d bytes, must be in [1, %d]", len(m.Proof), MaxProofBytes)
	}

	st := zk.Statement{
		Binding: zk.BindingToLimbs(binding),
		Asset:   asset,
		VPubIn:  m.VPubIn,
		VPubOut: m.VPubOut,
		Fee:     m.Fee,
	}
	var err error
	if st.Anchor, err = DigestFromBytes(m.Anchor); err != nil {
		return bad("anchor: %s", err)
	}
	for i, b := range m.Nullifiers {
		if st.Nullifiers[i], err = DigestFromBytes(b); err != nil {
			return bad("nullifier %d: %s", i, err)
		}
	}
	for j, b := range m.CmOut {
		if st.CmOut[j], err = DigestFromBytes(b); err != nil {
			return bad("cm_out %d: %s", j, err)
		}
	}
	// One pass through the same parser every verifier runs, so Go and the guest cannot disagree.
	parsed, err := zk.ParseStatement(st.Values())
	if err != nil {
		return bad("%s", err)
	}
	return parsed, nil
}
