package facilitator

import (
	"context"
	"encoding/base64"
	"fmt"
	"math/big"
	"time"
)

// Invalid-reason codes returned in VerifyResponse.InvalidReason.
const (
	ReasonUnsupportedVersion   = "unsupported_version"
	ReasonUnsupportedScheme    = "unsupported_scheme"
	ReasonUnsupportedNetwork   = "unsupported_network"
	ReasonUnsupportedAsset     = "unsupported_asset"
	ReasonUnsupportedTransport = "unsupported_transport"
	ReasonMalformedPayload     = "malformed_payload"
	ReasonUnexpectedMessages   = "unexpected_messages"
	ReasonRecipientMismatch    = "recipient_mismatch"
	ReasonAmountMismatch       = "amount_mismatch"
	ReasonKeyTypeNotAllowed    = "key_type_not_allowed"
	ReasonNotUnordered         = "not_unordered"
	ReasonBadSequence          = "sequence_must_be_zero"
	ReasonExpiryTooSoon        = "expiry_too_soon"
	ReasonExpiryTooFar         = "expiry_too_far"
	ReasonMemoMismatch         = "memo_mismatch"
	ReasonPayToModuleAccount   = "payto_is_module_account"
	ReasonFeeFieldsNotAllowed  = "fee_fields_not_allowed"
	ReasonBadSignature         = "invalid_signature"
	ReasonInsufficientFunds    = "insufficient_funds"
	ReasonSimulationFailed     = "simulation_failed"
	ReasonInternal             = "internal_error"
	ReasonAlreadySettled       = "already_settled"
	ReasonUnsupportedFlow      = "unsupported_flow"
	ReasonUnknownReference     = "unknown_reference"
	ReasonBadDisclosure        = "invalid_disclosure"
	ReasonAcceptedMismatch     = "invalid_payment_requirements"
)

// Size bounds. Every attacker-controlled size or number is bounded before it is
// decoded, parsed or multiplied.
const (
	// MaxTxBytes caps the decoded signed tx in a payload. A single-MsgSend
	// ML-DSA-65 tx is about 5.5 KB and a classic one under 0.5 KB; 64 KiB leaves
	// ample room (multisig, long memos) while bounding decode and parse work.
	MaxTxBytes = 64 << 10

	// maxAmountDigits: Cosmos integers are at most 256 bits = 78 decimal digits.
	// Longer strings are rejected before big.Int parsing (which is superlinear).
	maxAmountDigits = 78
)

// decodeTxPayload base64-decodes the payload tx, refusing empty or oversized input
// BEFORE allocating the decoded buffer.
func decodeTxPayload(s string) ([]byte, bool) {
	// DecodedLen is an upper bound that counts padding as data (up to 2 bytes
	// over), so allow that slack here and enforce the exact cap after decoding.
	if s == "" || base64.StdEncoding.DecodedLen(len(s)) > MaxTxBytes+2 {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 || len(raw) > MaxTxBytes {
		return nil, false
	}
	return raw, true
}

// Policy holds the facilitator's fixed configuration.
type Policy struct {
	Network string // e.g. "cosmos:my-testnet-1"
	Asset   string // base denom

	// AllowedKeyTypes are pubkey type URLs the chain accepts for payments.
	// Classic and PQ keys coexist: list both, and remove classic on phase-out.
	AllowedKeyTypes map[string]bool

	// MinRemaining is the least time that must remain before the tx expires.
	// MaxWindow is the most. Keep MaxWindow below the chain's unordered-tx
	// limit (10 minutes by default in the SDK).
	MinRemaining time.Duration
	MaxWindow    time.Duration

	MemoPrefix string // e.g. "x402:"

	// SponsorAddr is the address allowed as FeePayer when FeeMode is
	// "sponsored". Empty means the payer pays fees and no fee fields are allowed.
	SponsorAddr string
	// MinFeeBalance is added to the amount when the payer pays fees.
	MinFeeBalance *big.Int

	// ShieldAssetID is the asset id x/shield params register for Asset. It is
	// needed by the "shielded" method only.
	ShieldAssetID uint32

	// Flows lists the accepted flows. Empty means "send" only.
	Flows map[string]bool
}

// TxLookup finds a transaction by hash. A Broadcaster satisfies it.
type TxLookup interface {
	TxResult(ctx context.Context, txHash string) (found bool, code uint32, rawLog string, err error)
}

// Verifier performs the spec's verification steps.
type Verifier struct {
	Policy Policy
	Parser TxParser
	Sig    SignatureVerifier
	Chain  ChainReader
	Now    func() time.Time // injectable clock; defaults to time.Now

	// Lookup, if set, is used to refuse a payment whose tx is ALREADY on chain.
	// This is needed because Simulate skips the unordered-nonce check, so a
	// replayed or already-settled unordered tx still simulates fine. Set it in
	// production.
	Lookup TxLookup

	// Blobs resolves "reference" payloads. Nil disables that transport.
	Blobs *BlobStore
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func invalid(reason string) VerifyResponse {
	return VerifyResponse{IsValid: false, InvalidReason: reason}
}

// Verify runs every normative check. It does not broadcast anything.
func (v *Verifier) Verify(ctx context.Context, req VerifyRequest) VerifyResponse {
	_, resp := v.verify(ctx, req)
	return resp
}

func (v *Verifier) verify(ctx context.Context, req VerifyRequest) (*ParsedTx, VerifyResponse) {
	// 0. Protocol version.
	if reason := v.checkVersion(req); reason != "" {
		return nil, invalid(reason)
	}
	pr, pp := req.PaymentRequirements, req.PaymentPayload

	// 1. Scheme / network / asset must match what this facilitator supports.
	if reason := v.checkParams(pr, pp); reason != "" {
		return nil, invalid(reason)
	}

	// 2-3. Transport and decode.
	raw, reason := v.payloadBytes(pp)
	if reason != "" {
		return nil, invalid(reason)
	}
	tx, err := v.Parser.Parse(raw)
	if err != nil || tx == nil {
		return nil, invalid(ReasonMalformedPayload)
	}

	// 4-6. Message shape, recipient/amount, key type (see checkTxMatches).
	want, reason := v.checkTxMatches(pr, pp, tx)
	if reason != "" {
		return nil, invalid(reason)
	}

	// The offer the client says it accepted must be the one being verified.
	if !sameOffer(pp.Accepted, pr) {
		return nil, invalid(ReasonAcceptedMismatch)
	}

	// 7. Unordered-tx rules and the expiry window.
	if !tx.Unordered {
		return nil, invalid(ReasonNotUnordered)
	}
	if tx.Sequence != 0 {
		return nil, invalid(ReasonBadSequence)
	}
	now := v.now()
	remaining := tx.TimeoutTimestamp.Sub(now)
	if remaining < v.Policy.MinRemaining {
		return nil, invalid(ReasonExpiryTooSoon)
	}
	maxWindow := v.Policy.MaxWindow
	if pr.MaxTimeoutSeconds > 0 {
		// Compare in whole seconds: converting a huge client-supplied value to
		// time.Duration first would overflow int64.
		if pr.MaxTimeoutSeconds < int64(maxWindow/time.Second) {
			maxWindow = time.Duration(pr.MaxTimeoutSeconds) * time.Second
		}
	}
	if remaining > maxWindow {
		return nil, invalid(ReasonExpiryTooFar)
	}

	// 8. Memo binds the payment to this request.
	if reason := v.checkMemo(pr, tx); reason != "" {
		return nil, invalid(reason)
	}

	// 9. Fee fields. Payer-pays: none allowed. Sponsored: only our sponsor as payer.
	if v.Policy.SponsorAddr == "" {
		if tx.FeePayer != "" || tx.FeeGranter != "" {
			return nil, invalid(ReasonFeeFieldsNotAllowed)
		}
	} else if (tx.FeePayer != "" && tx.FeePayer != v.Policy.SponsorAddr) ||
		(tx.FeeGranter != "" && tx.FeeGranter != v.Policy.SponsorAddr) {
		return nil, invalid(ReasonFeeFieldsNotAllowed)
	}

	// 10. payTo must not be a module account. Bank's blocked list is narrower
	// than the set of module accounts (gov, ibc transfer, ica, ...).
	// A shielded payTo is not a chain account.
	var isMod bool
	if flowOf(pr) != FlowShielded {
		isMod, err = v.Chain.IsModuleAccount(ctx, pr.PayTo)
	}
	if err != nil {
		return nil, invalid(ReasonInternal)
	}
	if isMod {
		return nil, invalid(ReasonPayToModuleAccount)
	}

	// 11. Signature (NOT Simulate: Simulate skips signature checks).
	if err := v.Sig.Verify(ctx, tx); err != nil {
		return nil, invalid(ReasonBadSignature)
	}

	// 12. Balance, including fees when the payer pays them.
	bal, err := v.Chain.Balance(ctx, tx.From, pr.Asset)
	if err != nil {
		return nil, invalid(ReasonInternal)
	}
	need := new(big.Int).Set(want)
	if flowOf(pr) != FlowSend {
		need.SetInt64(0) // paid from the shielded pool; the signer only owes the tx fee
	}
	if v.Policy.SponsorAddr == "" && v.Policy.MinFeeBalance != nil {
		need.Add(need, v.Policy.MinFeeBalance)
	}
	if bal.Cmp(need) < 0 {
		return nil, invalid(ReasonInsufficientFunds)
	}

	// 13. Not already on chain. Simulate does NOT check the unordered nonce, so
	// without this a payment that already settled (or was broadcast by the payer)
	// would verify as valid, and /settle could report success for it.
	if v.Lookup != nil {
		found, _, _, err := v.Lookup.TxResult(ctx, TxHash(tx.Raw))
		if err != nil {
			return nil, invalid(ReasonInternal) // unknown: fail closed
		}
		if found {
			return nil, invalid(ReasonAlreadySettled) // landed, with any result code: its nonce is spent
		}
	}

	// 14. Simulation: messages would execute. Gas is also returned for pricing.
	if _, err := v.Chain.Simulate(ctx, tx.Raw); err != nil {
		return nil, invalid(ReasonSimulationFailed)
	}

	return tx, VerifyResponse{IsValid: true, Payer: tx.From}
}

// checkVersion refuses any x402 version other than X402Version. The version in
// the payload is required; the envelope's own copy may be omitted (0) but, when
// present, must agree.
func (v *Verifier) checkVersion(req VerifyRequest) string {
	if req.PaymentPayload.X402Version != X402Version {
		return ReasonUnsupportedVersion
	}
	if req.X402Version != 0 && req.X402Version != X402Version {
		return ReasonUnsupportedVersion
	}
	return ""
}

// checkParams is step 1: scheme, network and asset. It returns a reason code, or "".
func (v *Verifier) checkParams(pr PaymentRequirements, pp PaymentPayload) string {
	if pr.Scheme != SchemeExact || pp.Accepted.Scheme != SchemeExact {
		return ReasonUnsupportedScheme
	}
	if pr.Network != v.Policy.Network || pp.Accepted.Network != v.Policy.Network {
		return ReasonUnsupportedNetwork
	}
	if pr.Asset != v.Policy.Asset {
		return ReasonUnsupportedAsset
	}
	return ""
}

// checkTxMatches is steps 4-6: the tx is one MsgSend by one signer, pays exactly
// the required recipient and amount, and uses an allowed key type. It returns
// the parsed required amount and a reason code, or "".
func (v *Verifier) checkTxMatches(pr PaymentRequirements, pp PaymentPayload, tx *ParsedTx) (*big.Int, string) {
	// 4. Exactly one message of the flow's type, one signer, and nothing else.
	flow, msgType := flowOf(pr), MsgSendTypeURL
	if !v.flowAllowed(flow) {
		return nil, ReasonUnsupportedFlow
	}
	if flow != FlowSend {
		msgType = MsgShieldedTypeURL
	}
	if tx.MsgCount != 1 || tx.MsgTypeURL != msgType || tx.SignerCount != 1 || tx.PublicIn != 0 {
		return nil, ReasonUnexpectedMessages
	}
	if tx.From != tx.Signer {
		return nil, ReasonUnexpectedMessages
	}

	// 5. Recipient and amount: "exact" means exactly what was required.
	if flow != FlowShielded && tx.To != pr.PayTo {
		return nil, ReasonRecipientMismatch
	}
	if len(pr.Amount) == 0 || len(pr.Amount) > maxAmountDigits {
		return nil, ReasonAmountMismatch
	}
	want, ok := new(big.Int).SetString(pr.Amount, 10)
	if !ok || want.Sign() <= 0 {
		return nil, ReasonAmountMismatch
	}
	if flow == FlowShielded {
		if reason := v.checkShieldedPayment(pr, pp, tx, want); reason != "" {
			return nil, reason
		}
	} else if tx.Amount == nil || tx.Denom != pr.Asset || tx.Amount.Cmp(want) != 0 {
		return nil, ReasonAmountMismatch
	}

	// 6. Key type: payload claim, tx reality and policy must agree.
	if tx.SignerKeyType != pp.Payload.KeyType || !v.Policy.AllowedKeyTypes[tx.SignerKeyType] {
		return nil, ReasonKeyTypeNotAllowed
	}
	if len(pr.Extra.KeyTypes) > 0 && !contains(pr.Extra.KeyTypes, tx.SignerKeyType) {
		return nil, ReasonKeyTypeNotAllowed
	}
	return want, ""
}

// checkMemo is step 8: the memo binds the payment to this request's paymentId.
// The paymentId is REQUIRED. Without it any memo with the right prefix would
// pass and one signed payment could be replayed against any other request.
func (v *Verifier) checkMemo(pr PaymentRequirements, tx *ParsedTx) string {
	if pr.Extra.PaymentID == "" {
		return ReasonMemoMismatch
	}
	if tx.Memo != v.Policy.MemoPrefix+pr.Extra.PaymentID {
		return ReasonMemoMismatch
	}
	return ""
}

// bindingReason checks that tx is what THIS request asks for, using only the
// static checks (no clock, no chain state). Settle uses it before handing out a
// stored outcome for an already-settled payment: a stored success belongs to one
// signed tx, and must not be returned for a request with different requirements.
func (v *Verifier) bindingReason(req VerifyRequest, tx *ParsedTx) string {
	pr, pp := req.PaymentRequirements, req.PaymentPayload
	if reason := v.checkVersion(req); reason != "" {
		return reason
	}
	if reason := v.checkParams(pr, pp); reason != "" {
		return reason
	}
	if _, reason := v.checkTxMatches(pr, pp, tx); reason != "" {
		return reason
	}
	if !sameOffer(pp.Accepted, pr) {
		return ReasonAcceptedMismatch
	}
	return v.checkMemo(pr, tx)
}

// sameOffer compares the fields that decide what is paid, to whom and for which request.
func sameOffer(a, b PaymentRequirements) bool {
	return a.Scheme == b.Scheme && a.Network == b.Network && a.Amount == b.Amount &&
		a.Asset == b.Asset && a.PayTo == b.PayTo && a.MaxTimeoutSeconds == b.MaxTimeoutSeconds &&
		flowOf(a) == flowOf(b) && a.Extra.PaymentID == b.Extra.PaymentID
}

func flowOf(pr PaymentRequirements) string {
	if pr.Extra.Flow == "" {
		return FlowSend
	}
	return pr.Extra.Flow
}

func (v *Verifier) flowAllowed(flow string) bool {
	if len(v.Policy.Flows) == 0 {
		return flow == FlowSend
	}
	return (flow == FlowSend || flow == FlowUnshield || flow == FlowShielded) && v.Policy.Flows[flow]
}

// payloadBytes returns the signed tx a payload carries or refers to, or a reason code.
func (v *Verifier) payloadBytes(pp PaymentPayload) ([]byte, string) {
	switch {
	case pp.Payload.Transport == TransportInline && pp.Payload.Tx != "":
		if raw, ok := decodeTxPayload(pp.Payload.Tx); ok {
			return raw, ""
		}
		return nil, ReasonMalformedPayload
	case pp.Payload.Transport == TransportReference && pp.Payload.Ref != "" && v.Blobs != nil:
		if raw, ok := v.Blobs.Get(pp.Payload.Ref); ok {
			return raw, ""
		}
		return nil, ReasonUnknownReference
	}
	return nil, ReasonUnsupportedTransport
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// paymentKey identifies a payment for idempotency: network, payer and the
// signed bytes. Two submissions of the same signed tx map to the same key.
func paymentKey(network string, tx *ParsedTx) string {
	return fmt.Sprintf("%s|%s|%x", network, tx.From, hashBytes(tx.Raw))
}
