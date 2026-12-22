package facilitator

import (
	"encoding/binary"
	"math/big"
	"strconv"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// Disclosure opens the payee's output note. It carries no key: the verifier
// recomputes the commitment from the payee's address and compares.
type Disclosure struct {
	Output int         `json:"output"`
	Value  string      `json:"value"`
	Rand   zk.NoteRand `json:"rand"`
}

func digestFromBytes(b []byte) (d zk.Digest, ok bool) {
	if len(b) != 4*zk.DigestElems {
		return d, false
	}
	for i := range d {
		d[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return d, zk.IsCanonical(d[:])
}

// checkShieldedPayment is steps 5 for the "shielded" method: nothing public moves to
// anyone, and the disclosed note pays exactly the amount to payTo.
func (v *Verifier) checkShieldedPayment(pr PaymentRequirements, pp PaymentPayload, tx *ParsedTx, want *big.Int) string {
	if tx.To != "" || tx.Amount == nil || tx.Amount.Sign() != 0 {
		return ReasonUnexpectedMessages // a public payout does not belong here
	}
	if tx.Denom != pr.Asset {
		return ReasonAmountMismatch
	}
	payee, err := note.ParseAddress(pr.PayTo)
	if err != nil {
		return ReasonRecipientMismatch
	}
	d := pp.Payload.Disclosure
	if d == nil || d.Output < 0 || d.Output >= zk.NOut || len(tx.CmOut) != zk.NOut ||
		len(tx.Nullifiers) != zk.NIn || !zk.IsCanonical(d.Rand[:]) {
		return ReasonBadDisclosure
	}
	value, err := strconv.ParseUint(d.Value, 10, 64)
	if err != nil {
		return ReasonBadDisclosure
	}
	if !want.IsUint64() || value != want.Uint64() {
		return ReasonAmountMismatch
	}
	cm, ok1 := digestFromBytes(tx.CmOut[d.Output])
	rho, ok2 := digestFromBytes(tx.Nullifiers[d.Output])
	if !ok1 || !ok2 {
		return ReasonBadDisclosure
	}
	// The commitment covers the payee's key, the value and the asset.
	if zk.NoteCommitment(&payee.PK, value, v.Policy.ShieldAssetID, &rho, &d.Rand) != cm {
		return ReasonRecipientMismatch
	}
	return ""
}
