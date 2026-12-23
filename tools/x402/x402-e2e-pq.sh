#!/usr/bin/env bash
# End-to-end check, post-quantum only: one ML-DSA-65 payment through the
# facilitator's /verify and /settle. Classical key types are not supported and
# the script refuses to run if any classical key is in the keyring.
# NOT run by the author: adjust the variables, and read the output of every step.
#
# Prerequisites
#   - Node running on the default home (~/.lucidchain) with gRPC on localhost;
#     the facilitator running next to it, e.g.
#       X402_FACILITATOR_TOKEN=devtoken ./x402facilitator \
#         -config x402-facilitator.json -bech32-prefix <prefix> -allow-stubs
#     (-allow-stubs is needed only while adapters.Implemented is false)
#   - Facilitator config allows ONLY /cosmos.crypto.mldsa65.PubKey, and
#     network = cosmos:$CHAIN.
#   - Keys exist and the payer is FUNDED (an account must exist on chain):
#       lucidchaind keys add qr_payer --key-type ml_dsa_65
#       lucidchaind keys add qr_payee --key-type ml_dsa_65   # a plain account, not a module account
#     Use a fresh mnemonic for every ML-DSA key.
#   - jq and curl installed.
set -euo pipefail

# Temporary files stay under the work area, with or without env.sh sourced.
WORKAREA="${WORK:-$HOME/tmp_workarea}"
mkdir -p "$WORKAREA/tmp"
export TMPDIR="$WORKAREA/tmp"
X402_DIR="${X402_DIR:-$WORKAREA/x402}"
mkdir -p "$X402_DIR"

BIN=${BIN:-lucidchaind}
CHAIN=${CHAIN:-my-testnet-1}            # must equal the chain-id in the facilitator's network
NODE=${NODE:-tcp://localhost:26657}
DENOM=${DENOM:-uxlcd}
AMOUNT=${AMOUNT:-1000}
FAC=${FAC:-http://localhost:8402}       # facilitator listen address
TOKEN=${X402_FACILITATOR_TOKEN:-}
PAYER=${PAYER:-payer}
PAYEE=${PAYEE:-payee}
KEYTYPE=/cosmos.crypto.mldsa65.PubKey

# Fees must meet the node's minimum-gas-prices (fees >= gas * min gas price).
GAS=${GAS:-1500000}                     # ML-DSA verification uses ~1,000,000 gas
FEES=${FEES:-15000${DENOM}}

TIMEOUT=50s                              # must be <= maxTimeoutSeconds below and >= the facilitator's MinRemaining
MAX_TIMEOUT_SECONDS=60

# Refuse to run unless the payer and every key in the keyring are ML-DSA-65.
pq_preflight() {
  local pk bad
  pk=$($BIN keys show "$PAYER" --output json | jq -r '.pubkey')
  case $pk in
    *mldsa65*) ;;
    *) echo "FATAL: key $PAYER is not ML-DSA-65" >&2; exit 1;;
  esac
  bad=$($BIN keys list --output json | jq '[.[] | select(.pubkey | contains("mldsa65") | not)] | length')
  if [ "$bad" != 0 ]; then
    echo "FATAL: keyring has $bad non-ML-DSA-65 key(s); classical keys are not supported" >&2
    exit 1
  fi
}
pq_preflight

PAYTO=${PAYTO:-$($BIN keys show "$PAYEE" -a)}
ADDR=$($BIN keys show "$PAYER" -a)
PID="e2e-pq-$(date +%s)"

echo "=== $PAYER ($KEYTYPE) paymentId=$PID"

# Look up the account number first, so the query does not use up the timeout.
ACCNUM=$($BIN q auth account-info "$ADDR" --node "$NODE" -o json | jq -r '.info.account_number // "0"')

$BIN tx bank send "$PAYER" "$PAYTO" "${AMOUNT}${DENOM}" \
  --unordered --timeout-duration "$TIMEOUT" --note "x402:$PID" \
  --gas "$GAS" --fees "$FEES" --chain-id "$CHAIN" --node "$NODE" \
  --generate-only > "$X402_DIR/pq.unsigned.json"

# Online signing fills in the on-chain sequence even for unordered txs, so sign
# offline with sequence 0. The unsigned file already carries unordered=true and
# the timeout. Do not add --unordered here: it is mutually exclusive with --sequence.
$BIN tx sign "$X402_DIR/pq.unsigned.json" --from "$PAYER" --chain-id "$CHAIN" \
  --offline --account-number "$ACCNUM" --sequence 0 \
  --sign-mode direct > "$X402_DIR/pq.signed.json"

echo "sanity (expect unordered=true, sequence \"0\"):"
jq '{unordered: .body.unordered, timeout: .body.timeout_timestamp, memo: .body.memo, sequence: .auth_info.signer_infos[0].sequence}' "$X402_DIR/pq.signed.json"
jq -e '.body.unordered == true and ((.auth_info.signer_infos[0].sequence // "0") == "0")' \
  "$X402_DIR/pq.signed.json" >/dev/null || { echo "bad unordered/sequence" >&2; exit 1; }

TX=$($BIN tx encode "$X402_DIR/pq.signed.json")                 # base64 TxRaw = the payload "tx" field
echo "tx size (base64 chars): ${#TX}"               # ML-DSA-65 txs are large (~1.9 KB key + ~3.3 KB signature)

jq -n --arg tx "$TX" --arg kt "$KEYTYPE" --arg net "cosmos:$CHAIN" \
      --arg payto "$PAYTO" --arg pid "$PID" --arg amt "$AMOUNT" --arg denom "$DENOM" \
      --argjson mt "$MAX_TIMEOUT_SECONDS" '{
  x402Version: 2,
  paymentRequirements: {scheme: "exact", network: $net, amount: $amt, asset: $denom,
    payTo: $payto, maxTimeoutSeconds: $mt,
    extra: {assetTransferMethod: "send", paymentId: $pid}}}
  | .paymentPayload = {x402Version: 2, accepted: .paymentRequirements,
    payload: {transport: "inline", keyType: $kt, tx: $tx}}' > "$X402_DIR/pq.req.json"

BEFORE=$($BIN q bank balances "$PAYTO" --node "$NODE" -o json | jq -c .balances)
echo "payee balance before: $BEFORE"

echo "--- /verify"
curl -sS -H "Authorization: Bearer $TOKEN" -d @"$X402_DIR/pq.req.json" "$FAC/verify"; echo

echo "--- /settle"
OUT=$(curl -sS -H "Authorization: Bearer $TOKEN" -d @"$X402_DIR/pq.req.json" "$FAC/settle")
echo "$OUT"

echo "--- /settle again (must be REFUSED with already_settled; never a second success)"
curl -sS -H "Authorization: Bearer $TOKEN" -d @"$X402_DIR/pq.req.json" "$FAC/settle"; echo

echo "--- /verify after settling (must now be invalid: the tx is already on chain)"
curl -sS -H "Authorization: Bearer $TOKEN" -d @"$X402_DIR/pq.req.json" "$FAC/verify"; echo

HASH=$(echo "$OUT" | jq -r '.transaction // empty')
if [ -n "$HASH" ]; then
  echo "--- on-chain result (expect code 0)"
  $BIN q tx "$HASH" --node "$NODE" -o json > "$X402_DIR/pq.onchain.json"
  jq '{height, code, txhash, raw_log}' "$X402_DIR/pq.onchain.json"

  # The signer key type recorded on chain must be ML-DSA-65. The JSON path is an
  # assumption; if it is absent the check is skipped, not failed.
  ONCHAIN_TYPE=$(jq -r '.tx.auth_info.signer_infos[0].public_key."@type" // empty' "$X402_DIR/pq.onchain.json")
  if [ -n "$ONCHAIN_TYPE" ] && [ "$ONCHAIN_TYPE" != "$KEYTYPE" ]; then
    echo "FAIL: on-chain signer key type is $ONCHAIN_TYPE, expected $KEYTYPE" >&2
    exit 1
  fi
  echo "on-chain signer key type: ${ONCHAIN_TYPE:-not found in tx JSON (skipped)}"
fi
echo

echo "Payee balance (should have grown by ${AMOUNT}${DENOM}; was $BEFORE):"
$BIN q bank balances "$PAYTO" --node "$NODE"