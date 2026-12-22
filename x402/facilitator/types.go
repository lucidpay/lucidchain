// Package facilitator is a skeleton facilitator for an x402 "exact" scheme
// on a Cosmos SDK chain. See x402-cosmos-exact-spec.md for the normative rules.
//
// The core verify/settle logic here has NO Cosmos SDK imports. Everything that
// touches the SDK or the node sits behind the interfaces in ports.go, so the
// logic can be unit-tested and the adapters written and checked against your
// exact SDK version (v0.55.x) separately.
//

package facilitator

import "encoding/json"

// X402Version is the only x402 protocol version this facilitator speaks.
// /supported advertises it, and /verify and /settle refuse anything else.
const X402Version = 2

// Scheme and flow identifiers.
const (
	SchemeExact = "exact"

	FlowSend     = "send"     // payer signs a single bank MsgSend
	FlowUnshield = "unshield" // payer spends shielded notes to a transparent payTo
	FlowShielded = "shielded" // payer creates a private note for the lcshield1... payTo

	TransportInline    = "inline"    // full signed tx inside the payment header
	TransportReference = "reference" // short reference, tx uploaded to /upload

	MsgSendTypeURL     = "/cosmos.bank.v1beta1.MsgSend"
	MsgShieldedTypeURL = "/lucidchain.shield.v1.MsgShieldedTransfer"
)

// PaymentRequirements is what the resource server advertises in its 402 response.
type PaymentRequirements struct {
	Scheme            string            `json:"scheme"`
	Network           string            `json:"network"` // CAIP-2, e.g. "cosmos:my-testnet-1"
	Amount            string            `json:"amount"`  // integer string in base-denom units
	Asset             string            `json:"asset"`   // base denom, e.g. "uxlcd"
	PayTo             string            `json:"payTo"`   // bech32 address
	MaxTimeoutSeconds int64             `json:"maxTimeoutSeconds"`
	Extra             RequirementsExtra `json:"extra"`
}

// RequirementsExtra carries the Cosmos-specific scheme parameters.
type RequirementsExtra struct {
	Flow       string   `json:"assetTransferMethod,omitempty"` // "send" (default) | "unshield" | "shielded"
	KeyTypes   []string `json:"keyTypes,omitempty"`            // accepted pubkey type URLs
	Transports []string `json:"transports,omitempty"`          // accepted payload transports
	FeeMode    string   `json:"feeMode,omitempty"`             // "payer" | "sponsored"
	PaymentID  string   `json:"paymentId,omitempty"`           // bound into the tx memo

	// Set by the resource server so the payer can upload a "reference" tx.
	UploadURL    string `json:"uploadUrl,omitempty"`
	UploadTicket string `json:"uploadTicket,omitempty"`
}

// ResourceInfo describes the protected resource.
type ResourceInfo struct {
	URL         string   `json:"url"`
	Description string   `json:"description,omitempty"`
	MimeType    string   `json:"mimeType,omitempty"`
	ServiceName string   `json:"serviceName,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	IconURL     string   `json:"iconUrl,omitempty"`
}

// PaymentPayload is what the client sends back in the payment header. Accepted is
// the offer the client chose. It is client input: it must equal the requirements
// the resource server sends, and never replaces them.
type PaymentPayload struct {
	X402Version int                        `json:"x402Version"`
	Resource    *ResourceInfo              `json:"resource,omitempty"`
	Accepted    PaymentRequirements        `json:"accepted"`
	Payload     CosmosPayload              `json:"payload"`
	Extensions  map[string]json.RawMessage `json:"extensions,omitempty"`
}

// CosmosPayload is the scheme-specific part of the payment payload.
type CosmosPayload struct {
	Transport string `json:"transport"`     // "inline" | "reference"
	KeyType   string `json:"keyType"`       // pubkey type URL the payer signed with
	Tx        string `json:"tx,omitempty"`  // base64 TxRaw (inline)
	Ref       string `json:"ref,omitempty"` // reference id (reference)
	// Disclosure is required by the "shielded" method only.
	Disclosure *Disclosure `json:"disclosure,omitempty"`
}

// VerifyRequest / SettleRequest share one shape.
type VerifyRequest struct {
	X402Version         int                 `json:"x402Version"`
	PaymentPayload      PaymentPayload      `json:"paymentPayload"`
	PaymentRequirements PaymentRequirements `json:"paymentRequirements"`
}

type SettleRequest = VerifyRequest

type VerifyResponse struct {
	IsValid       bool   `json:"isValid"`
	InvalidReason string `json:"invalidReason,omitempty"`
	Payer         string `json:"payer,omitempty"`
}

type SettleResponse struct {
	Success     bool   `json:"success"`
	ErrorReason string `json:"errorReason,omitempty"`
	Payer       string `json:"payer,omitempty"`
	Transaction string `json:"transaction"` // tx hash, "" if none
	Network     string `json:"network"`
	// Duplicate is true when this answer repeats an earlier settlement of the
	// same signed tx instead of settling anything new. Extension field: resource
	// servers should not serve a second time for a duplicate.
	Duplicate bool `json:"duplicate,omitempty"`
}

type SupportedKind struct {
	X402Version int               `json:"x402Version"`
	Scheme      string            `json:"scheme"`
	Network     string            `json:"network"`
	Extra       RequirementsExtra `json:"extra"`
}

type SupportedResponse struct {
	Kinds      []SupportedKind     `json:"kinds"`
	Extensions []string            `json:"extensions"`
	Signers    map[string][]string `json:"signers"` // empty: the facilitator holds no keys
}
