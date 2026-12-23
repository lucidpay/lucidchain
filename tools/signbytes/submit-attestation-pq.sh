#!/usr/bin/env bash
# submit-attestation-pq.sh: sign (ML-DSA-65) and submit an attestation for the
# latest checkpoint of a sidechain. TESTNET ONLY (exports the private key).
#
# The signer's ML-DSA-65 public key must be in the attestor's signer_keys, and
# x/attestor must be able to verify ML-DSA-65 signatures.
# Needs: lucidchaind, go, jq, xxd, base64.
#   NO_SUBMIT=1  only write the signatures file
set -euo pipefail
umask 077

# Temporary files stay under the work area, with or without env.sh sourced.
WORKAREA="${WORK:-$HOME/tmp_workarea}"
mkdir -p "$WORKAREA/tmp"
export TMPDIR="$WORKAREA/tmp"

BIN="${BIN:-lucidchaind}"
CHAIN_ID="${CHAIN_ID:-my-testnet-1}"
OPERATOR_KEY="${OPERATOR_KEY:-attestor-operator}"
SIGNER_KEY="${SIGNER_KEY:-attestorkey2}"
SIGNER_INDEX="${SIGNER_INDEX:-0}"
SCHEMA_ID="${SCHEMA_ID:-kyc-v1}"
ATTESTOR_ID="${ATTESTOR_ID:-acme}"
SIDECHAIN_ID="${SIDECHAIN_ID:-hospitality-platform-01}"
GAS_PRICES="${GAS_PRICES:-0uxlcd}"
NO_SUBMIT="${NO_SUBMIT:-0}"
SEQ="${SEQ:-}"
CHECKPOINT_HASH_HEX="${CHECKPOINT_HASH_HEX:-}"
REPO="${REPO:-$HOME/go/src/github.com/lucidpay/lucidchain}"
JSON_DIR="$(realpath -m "${JSON_DIR:-$WORKAREA/json}")"
CLAIM_FILE="$(realpath -m "${CLAIM_FILE:-$JSON_DIR/claim.json}")"
SIGS_FILE="$(realpath -m "${SIGS_FILE:-$JSON_DIR/sigs.json}")"

die() { echo "error: $*" >&2; exit 1; }

for c in "$BIN" go jq xxd base64 realpath; do
  command -v "$c" >/dev/null || die "missing: $c"
done
cd "$REPO" || die "repo not found: $REPO"
mkdir -p "$JSON_DIR" "$(dirname "$SIGS_FILE")"
[[ -f $CLAIM_FILE ]] || die "claim file not found: $CLAIM_FILE"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- ML-DSA-65 signer: private key hex on stdin, message file as argument ------
cat > "$WORK/main.go" <<'GO'
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func main() {
	in, err := io.ReadAll(os.Stdin)
	must(err)
	raw, err := hex.DecodeString(strings.TrimSpace(string(in)))
	must(err)
	priv, err := mldsa65.NewPrivateKeyFromBytes(raw)
	must(err)
	msg, err := os.ReadFile(os.Args[1])
	must(err)
	sig, err := priv.Sign(msg) // raw message, no pre-hash
	must(err)
	pub := priv.PubKey()
	if pub == nil || !pub.VerifySignature(msg, sig) {
		must(fmt.Errorf("signature does not verify locally"))
	}
	fmt.Println(base64.StdEncoding.EncodeToString(pub.Bytes()))
	fmt.Println(hex.EncodeToString(sig))
}
GO
go build -o "$WORK/mlsign" "$WORK/main.go"

# --- checkpoint ----------------------------------------------------------------
if [[ -z $SEQ || -z $CHECKPOINT_HASH_HEX ]]; then
  CP="$("$BIN" query checkpoint latest-checkpoint "$SIDECHAIN_ID" -o json)"
  SEQ="${SEQ:-$(jq -r .checkpoint.lc_sequence <<<"$CP")}"
  CHECKPOINT_HASH_HEX="${CHECKPOINT_HASH_HEX:-$(jq -r .checkpoint.checkpoint_hash <<<"$CP" | base64 -d | xxd -p -c 256)}"
fi
echo "Checkpoint: sidechain=$SIDECHAIN_ID seq=$SEQ hash=$CHECKPOINT_HASH_HEX"

# --- sign bytes ----------------------------------------------------------------
SIGN_HEX="$("$BIN" tx attestor sign-bytes "$SCHEMA_ID" "$ATTESTOR_ID" "$SIDECHAIN_ID" "$SEQ" \
  --claim-file "$CLAIM_FILE" --checkpoint-hash "$CHECKPOINT_HASH_HEX" \
  --chain-id "$CHAIN_ID" | tr -d '[:space:]')"
[[ -n $SIGN_HEX ]] || die "sign-bytes returned nothing"
xxd -r -p <<<"$SIGN_HEX" > "$WORK/msg.bin"

# --- sign ------------------------------------------------------------------------
KEY="$("$BIN" keys export "$SIGNER_KEY" --unarmored-hex --unsafe -y | tr -d '[:space:]')" ||
  die "cannot export '$SIGNER_KEY' (does it exist?)"
[[ ${#KEY} -eq 8064 ]] ||
  die "'$SIGNER_KEY' exported ${#KEY} hex chars; ML-DSA-65 needs 8064. Check: $BIN keys show $SIGNER_KEY -p"
OUT="$("$WORK/mlsign" "$WORK/msg.bin" <<<"$KEY")"
unset KEY
PUB_B64="$(sed -n 1p <<<"$OUT")"
SIG_HEX="$(sed -n 2p <<<"$OUT")"
[[ ${#SIG_HEX} -eq 6618 ]] || die "unexpected signature length"

"$BIN" query attestor attestor "$ATTESTOR_ID" -o json | grep -qF "$PUB_B64" ||
  die "$SIGNER_KEY's public key is not in $ATTESTOR_ID's signer_keys; register it first"

printf '[{"signer_index": %s, "signature": "%s"}]\n' "$SIGNER_INDEX" "$SIG_HEX" > "$SIGS_FILE"
echo "Wrote $SIGS_FILE"
[[ $NO_SUBMIT == 1 ]] && exit 0

# --- submit and verify -----------------------------------------------------------
RESP="$("$BIN" tx attestor submit-attestation "$SCHEMA_ID" "$ATTESTOR_ID" "$SIDECHAIN_ID" "$SEQ" \
  --claim-file "$CLAIM_FILE" --signatures-file "$SIGS_FILE" \
  --from "$OPERATOR_KEY" --chain-id "$CHAIN_ID" \
  --gas auto --gas-adjustment 1.5 --gas-prices "$GAS_PRICES" -y -o json)"
[[ $(jq -r .code <<<"$RESP") == 0 ]] || die "rejected: $(jq -r .raw_log <<<"$RESP")"
TX="$(jq -r .txhash <<<"$RESP")"
echo "txhash: $TX"

RESULT=""
for _ in {1..30}; do
  sleep 2
  RESULT="$("$BIN" query tx "$TX" -o json 2>/dev/null)" && break
done
[[ -n $RESULT ]] || die "tx not found yet; check $TX before running again"
[[ $(jq -r .code <<<"$RESULT") == 0 ]] || die "tx failed: $(jq -r .raw_log <<<"$RESULT")"
"$BIN" query attestor checkpoint-attestations "$SIDECHAIN_ID" "$SEQ"