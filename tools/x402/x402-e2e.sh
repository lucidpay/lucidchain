#!/usr/bin/env bash
# End-to-end check: one classic (secp256k1) and one ML-DSA-65 payment through the
# facilitator's /verify and /settle. NOT run by the author: adjust the variables,
# and read the output of every step.
#
# Prerequisites
#   - Node running with gRPC on localhost; the facilitator running next to it, e.g.
#       X402_FACILITATOR_TOKEN=devtoken ./x402facilitator \
#         -config x402-facilitator.json -bech32-prefix <prefix> -allow-stubs
#     (-allow-stubs is needed only while adapters.Implemented is false)
#   - Facilitator config allows BOTH key types, and network = cosmos:$CHAIN.
#   - Keys exist and the payers are FUNDED (an account must exist on chain):
#       lucidchaind keys add payer-classic
#       lucidchaind keys add payer-pq --key-type ml_dsa_65
#       lucidchaind keys add payee          # a plain account, not a module account
#   - jq and curl installed.
set -euo pipefail

BIN=${BIN:-lucidchaind}
CHAIN=${CHAIN:-my-testnet-1}            # must equal the chain-id in the facilitator's network
NODE=${NODE:-tcp://localhost:26657}
DENOM=${DENOM:-uxlcd}
AMOUNT=${AMOUNT:-1000}
FAC=${FAC:-http://localhost:8402}       # facilitator listen address
TOKEN=${X402_FACILITATOR_TOKEN:-}
PAYTO=${PAYTO:-$($BIN keys show payee -a)}

# Fees must meet the node's minimum-gas-prices (fees >= gas * min gas price).
GAS_CLASSIC=${GAS_CLASSIC:-200000}
FEES_CLASSIC=${FEES_CLASSIC:-2000${DENOM}}
GAS_PQ=${GAS_PQ:-1500000}               # PQ verification uses ~1,000,000 gas
FEES_PQ=${FEES_PQ:-15000${DENOM}}

TIMEOUT=50s                              # must be <= maxTimeoutSeconds below and >= the facilitator's MinRemaining
MAX_TIMEOUT_SECONDS=60

pay() { # pay <key-name> <pubkey-type-url> <gas> <fees>
  local key=$1 keytype=$2 gas=$3 fees=$4
  local pid="e2e-${key}-$(date +%s)"

  echo "=== $key ($keytype) paymentId=$pid"

  # Look up the account number first, so the query does not use up the timeout.
  local addr info accnum
  addr=$($BIN keys show "$key" -a)
  info=$($BIN q auth account-info "$addr" --node "$NODE" -o json)
  accnum=$(echo "$info" | jq -r '.info.account_number // "0"')

  $BIN tx bank send "$key" "$PAYTO" "${AMOUNT}${DENOM}" \
    --unordered --timeout-duration "$TIMEOUT" --note "x402:$pid" \
    --gas "$gas" --fees "$fees" --chain-id "$CHAIN" --node "$NODE" \
    --generate-only > "$key.unsigned.json"

  # Online signing fills in the on-chain sequence even for unordered txs, so
  # sign offline with sequence 0. The unsigned file already carries
  # unordered=true and the timeout. 
  $BIN tx sign "$key.unsigned.json" --from "$key" --chain-id "$CHAIN" \
    --offline --account-number "$accnum" --sequence 0 \
    --sign-mode direct > "$key.signed.json"

  echo "sanity (expect unordered=true, sequence \"0\"):"
  jq '{unordered: .body.unordered, timeout: .body.timeout_timestamp, memo: .body.memo, sequence: .auth_info.signer_infos[0].sequence}' "$key.signed.json"
  jq -e '.body.unordered == true and ((.auth_info.signer_infos[0].sequence // "0") == "0")' \
    "$key.signed.json" >/dev/null || { echo "bad unordered/sequence" >&2; exit 1; }

  local tx
  tx=$($BIN tx encode "$key.signed.json")           # base64 TxRaw = the payload "tx" field
  echo "tx size (base64 chars): ${#tx}"

  jq -n --arg tx "$tx" --arg kt "$keytype" --arg net "cosmos:$CHAIN" \
        --arg payto "$PAYTO" --arg pid "$pid" --arg amt "$AMOUNT" --arg denom "$DENOM" \
        --argjson mt "$MAX_TIMEOUT_SECONDS" '{
    x402Version: 2,
    paymentPayload: {x402Version: 2, scheme: "exact", network: $net,
      payload: {transport: "inline", keyType: $kt, tx: $tx}},
    paymentRequirements: {scheme: "exact", network: $net, amount: $amt, asset: $denom,
      payTo: $payto, maxTimeoutSeconds: $mt,
      extra: {flow: "send", paymentId: $pid}}}' > "$key.req.json"

  echo "--- /verify"
  curl -sS -H "Authorization: Bearer $TOKEN" -d @"$key.req.json" "$FAC/verify"; echo

  echo "--- /settle"
  local out
  out=$(curl -sS -H "Authorization: Bearer $TOKEN" -d @"$key.req.json" "$FAC/settle")
  echo "$out"

  echo "--- /settle again (must be REFUSED with already_settled; never a second success)"
  curl -sS -H "Authorization: Bearer $TOKEN" -d @"$key.req.json" "$FAC/settle"; echo

  echo "--- /verify after settling (must now be invalid: the tx is already on chain)"
  curl -sS -H "Authorization: Bearer $TOKEN" -d @"$key.req.json" "$FAC/verify"; echo

  local hash
  hash=$(echo "$out" | jq -r '.transaction // empty')
  if [ -n "$hash" ]; then
    echo "--- on-chain result (expect code 0)"
    $BIN q tx "$hash" --node "$NODE" -o json | jq '{height, code, txhash, raw_log}'
  fi
  echo
}

pay payer-classic /cosmos.crypto.secp256k1.PubKey "$GAS_CLASSIC" "$FEES_CLASSIC"
pay payer-pq      /cosmos.crypto.mldsa65.PubKey   "$GAS_PQ"      "$FEES_PQ"

echo "Payee balance (should have grown by 2 x ${AMOUNT}${DENOM}):"
$BIN q bank balances "$PAYTO" --node "$NODE"