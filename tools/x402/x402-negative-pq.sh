#!/usr/bin/env bash
# Negative tests against a LIVE facilitator, post-quantum only: every bad payment
# must be rejected by /verify with the expected reason, rejected by /settle, and
# move no funds. Classical key types are not supported: there is no classical
# payer, and the script refuses to run if any classical key is in the keyring.
# Companion to x402-e2e-pq.sh (same prerequisites: facilitator running, a funded
# ML-DSA-65 payer, a payee key, jq and curl).
#
#   export X402_FACILITATOR_TOKEN=devtoken
#   ./x402-negative-pq.sh
set -uo pipefail

# Temporary files stay under the work area, with or without env.sh sourced.
WORKAREA="${WORK:-$HOME/tmp_workarea}"
mkdir -p "$WORKAREA/tmp"
export TMPDIR="$WORKAREA/tmp"

BIN=${BIN:-lucidchaind}
CHAIN=${CHAIN:-my-testnet-1}
NODE=${NODE:-tcp://localhost:26657}
DENOM=${DENOM:-uxlcd}
AMOUNT=${AMOUNT:-1000}
FAC=${FAC:-http://localhost:8402}
TOKEN=${X402_FACILITATOR_TOKEN:-}
PAYER=${PAYER:-payer}
PAYEE=${PAYEE:-payee}
PQT=/cosmos.crypto.mldsa65.PubKey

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
OTHER=${OTHER:-$($BIN keys show validator -a)}   # any other valid address

GAS=${GAS:-1500000}; FEES=${FEES:-15000${DENOM}}    # ML-DSA verification uses ~1,000,000 gas
MAX_TIMEOUT_SECONDS=60

W=$(mktemp -d); RUN=$(date +%s)
trap 'rm -rf "$W"' EXIT
PASS=0; FAIL=0; SKIP=0

# mktx name=... [key=$PAYER] [unordered=yes|no] [timeout=50s] [chain=$CHAIN]
#      [amount=$AMOUNT] [to=$PAYTO] [granter=ADDR] [tamper=NEWAMOUNT]
# Prints the base64 TxRaw on stdout. Returns non-zero if a CLI step fails.
mktx() {
  local name="" key=$PAYER unordered=yes timeout=50s chain=$CHAIN amount=$AMOUNT to=$PAYTO tamper=""
  local extra=() kv
  for kv in "$@"; do
    case ${kv%%=*} in
      name) name=${kv#*=};; key) key=${kv#*=};; unordered) unordered=${kv#*=};;
      timeout) timeout=${kv#*=};; chain) chain=${kv#*=};; amount) amount=${kv#*=};;
      to) to=${kv#*=};; tamper) tamper=${kv#*=};; granter) extra+=(--fee-granter "${kv#*=}");;
    esac
  done

  # Unordered txs are signed offline with sequence 0, because online signing
  # fills in the on-chain sequence. Ordered txs are still signed online.
  local uflags=() sflags=(--node "$NODE")
  if [ "$unordered" = yes ]; then
    uflags=(--unordered --timeout-duration "$timeout")
    # Query before generating, so it does not use up the timeout.
    local addr info accnum
    addr=$($BIN keys show "$key" -a) || return 1
    info=$($BIN q auth account-info "$addr" --node "$NODE" -o json) || return 1
    accnum=$(jq -r '.info.account_number // "0"' <<<"$info") || return 1
    sflags=(--offline --account-number "$accnum" --sequence 0)
  fi

  $BIN tx bank send "$key" "$to" "${amount}${DENOM}" ${uflags[@]+"${uflags[@]}"} \
    --note "x402:neg-$name-$RUN" --gas "$GAS" --fees "$FEES" \
    --chain-id "$CHAIN" --node "$NODE" ${extra[@]+"${extra[@]}"} \
    --generate-only > "$W/$name.unsigned.json" 2>"$W/$name.err" || { cat "$W/$name.err" >&2; return 1; }

  $BIN tx sign "$W/$name.unsigned.json" --from "$key" --chain-id "$chain" \
    --sign-mode direct "${sflags[@]}" > "$W/$name.signed.json" 2>"$W/$name.err" \
    || { cat "$W/$name.err" >&2; return 1; }

  if [ "$unordered" = yes ]; then
    jq -e '.body.unordered == true and ((.auth_info.signer_infos[0].sequence // "0") == "0")' \
      "$W/$name.signed.json" >/dev/null || { echo "$name: bad unordered/sequence" >&2; return 1; }
  fi

  if [ -n "$tamper" ]; then   # change the amount AFTER signing: a forgery attempt
    jq --arg a "$tamper" '.body.messages[0].amount[0].amount = $a' "$W/$name.signed.json" > "$W/$name.t.json" \
      && mv "$W/$name.t.json" "$W/$name.signed.json"
  fi
  $BIN tx encode "$W/$name.signed.json"
}

# mkreq <tx-b64> <keytype> <network> <payTo> <amount> <asset> <paymentId>
mkreq() {
  jq -n --arg tx "$1" --arg kt "$2" --arg net "$3" --arg payto "$4" --arg amt "$5" \
        --arg asset "$6" --arg pid "$7" --argjson mt "$MAX_TIMEOUT_SECONDS" '{
    x402Version: 2,
    paymentRequirements: {scheme: "exact", network: $net, amount: $amt, asset: $asset,
      payTo: $payto, maxTimeoutSeconds: $mt,
      extra: {assetTransferMethod: "send", paymentId: $pid}}}
  | .paymentPayload = {x402Version: 2, accepted: .paymentRequirements,
      payload: {transport: "inline", keyType: $kt, tx: $tx}}'
}

post() { curl -sS -m 30 -H "Authorization: Bearer $TOKEN" -d @"$2" "$FAC/$1"; }
pid_of() { echo "neg-$1-$RUN"; }

ok()   { PASS=$((PASS+1)); echo "PASS  $*"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL  $*"; }
skip() { SKIP=$((SKIP+1)); echo "SKIP  $*"; }

# expect_reject <name> <expected-reason> <request-file>
expect_reject() {
  local name=$1 want=$2 f=$3 out valid reason
  out=$(post verify "$f"); valid=$(jq -r '.isValid' <<<"$out" 2>/dev/null); reason=$(jq -r '.invalidReason // ""' <<<"$out" 2>/dev/null)
  if [ "$valid" = false ] && [ "$reason" = "$want" ]; then ok "$name  /verify -> $reason"
  else bad "$name  /verify expected invalid/$want, got: $out"; fi

  out=$(post settle "$f"); valid=$(jq -r '.success' <<<"$out" 2>/dev/null); reason=$(jq -r '.errorReason // ""' <<<"$out" 2>/dev/null)
  if [ "$valid" = false ] && [ "$reason" = "$want" ]; then ok "$name  /settle -> $reason (refused)"
  else bad "$name  /settle expected refusal/$want, got: $out"; fi
}

# build <name> <mktx args...>: sets TXB64 or returns 1 (and records a SKIP)
build() {
  local name=$1; shift
  if TXB64=$(mktx name="$name" "$@"); then return 0; fi
  skip "$name  (could not build the tx with the CLI; see error above)"; return 1
}

BEFORE=$($BIN q bank balances "$PAYTO" --node "$NODE" -o json | jq -c .balances)
echo "payee balance before: $BEFORE"
echo

# ---- control: a good payment must be VALID, or the failures below prove nothing
if build control; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of control)" > "$W/control.json"
  out=$(post verify "$W/control.json")
  if [ "$(jq -r .isValid <<<"$out")" = true ]; then ok "control (valid payment) /verify -> valid  [never settled]"
  else bad "control payment is NOT valid, fix the setup first: $out"; fi
fi

# ---- field mismatches (valid signed tx, wrong requirements)
if build c1; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$((AMOUNT+1))" "$DENOM" "$(pid_of c1)" > "$W/c1.json"
  expect_reject "amount differs from requirement" amount_mismatch "$W/c1.json"

  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$OTHER" "$AMOUNT" "$DENOM" "$(pid_of c1)" > "$W/c2.json"
  expect_reject "recipient differs from payTo" recipient_mismatch "$W/c2.json"

  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "some-other-payment-id" > "$W/c3.json"
  expect_reject "memo does not match paymentId" memo_mismatch "$W/c3.json"

  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "ufakecoin" "$(pid_of c1)" > "$W/c4.json"
  expect_reject "wrong asset" unsupported_asset "$W/c4.json"

  mkreq "$TXB64" $PQT "cosmos:some-other-chain-1" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of c1)" > "$W/c5.json"
  expect_reject "wrong network" unsupported_network "$W/c5.json"

  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of c1)" \
    | jq '.paymentRequirements.scheme = "upto" | .paymentPayload.accepted.scheme = "upto"' > "$W/c6.json"
  expect_reject "wrong scheme" unsupported_scheme "$W/c6.json"

  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of c1)" \
    | jq '.paymentPayload.x402Version = 1' > "$W/c6v.json"
  expect_reject "wrong x402 version in the payload" unsupported_version "$W/c6v.json"

  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of c1)" \
    | jq '.x402Version = 3' > "$W/c6w.json"
  expect_reject "x402 version disagrees with the envelope" unsupported_version "$W/c6w.json"

  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of c1)" \
    | jq '.paymentPayload.payload.transport = "reference"' > "$W/c7.json"
  expect_reject "unsupported transport" unsupported_transport "$W/c7.json"

  # What the client says it accepted must be what the server asks for.
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of c1)" \
    | jq '.paymentPayload.accepted.amount = "1"' > "$W/c10.json"
  expect_reject "accepted differs from requirements" invalid_payment_requirements "$W/c10.json"

  # Classical key types must be refused. These use a PQ-signed tx that CLAIMS a
  # classical type, so no classical key is ever created. The exact reason string
  # is an assumption: if the facilitator reports a different reason, adjust it.
  mkreq "$TXB64" /cosmos.crypto.secp256k1.PubKey "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of c1)" > "$W/c8.json"
  expect_reject "payload claims secp256k1 (classical not allowed)" key_type_not_allowed "$W/c8.json"

  mkreq "$TXB64" /cosmos.crypto.ed25519.PubKey "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of c1)" > "$W/c9.json"
  expect_reject "payload claims ed25519 (classical not allowed)" key_type_not_allowed "$W/c9.json"
fi

# ---- malformed payloads
mkreq "not-base64!!" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "x" > "$W/m1.json"
expect_reject "payload tx is not base64" malformed_payload "$W/m1.json"
mkreq "$(printf 'garbage' | base64)" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "x" > "$W/m2.json"
expect_reject "payload tx is not a transaction" malformed_payload "$W/m2.json"

# ---- tx-shape rules
if build ordered unordered=no; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of ordered)" > "$W/o1.json"
  expect_reject "ordered tx (not unordered)" not_unordered "$W/o1.json"
fi

if build far timeout=30m; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of far)" > "$W/f1.json"
  expect_reject "expiry too far in the future" expiry_too_far "$W/f1.json"
fi

if build soon timeout=2s; then
  sleep 5   # let it expire
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of soon)" > "$W/s1.json"
  expect_reject "expired tx" expiry_too_soon "$W/s1.json"
fi

if build granter granter="$OTHER"; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of granter)" > "$W/g1.json"
  expect_reject "fee granter set (payer-pays mode)" fee_fields_not_allowed "$W/g1.json"
fi

# ---- payTo is a module account (gov)
GOV=$($BIN q auth module-account gov --node "$NODE" -o json 2>/dev/null | jq -r '[.. | .address? // empty] | .[0] // empty')
if [ -n "$GOV" ] && build gov to="$GOV"; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$GOV" "$AMOUNT" "$DENOM" "$(pid_of gov)" > "$W/gov1.json"
  expect_reject "payTo is the gov module account" payto_is_module_account "$W/gov1.json"
else
  skip "payTo module account  (could not look up the gov module account address)"
fi

# ---- signature failures (these reach the cryptographic check)
if build wrongchain chain="some-other-chain-1"; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$AMOUNT" "$DENOM" "$(pid_of wrongchain)" > "$W/w1.json"
  expect_reject "signed for a different chain-id" invalid_signature "$W/w1.json"
fi

if build tamper tamper=999; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "999" "$DENOM" "$(pid_of tamper)" > "$W/t1.json"
  expect_reject "ML-DSA: amount altered after signing" invalid_signature "$W/t1.json"
fi

# ---- funds (valid signature, payer cannot afford it)
HUGE=999999999999
if build broke amount=$HUGE; then
  mkreq "$TXB64" $PQT "cosmos:$CHAIN" "$PAYTO" "$HUGE" "$DENOM" "$(pid_of broke)" > "$W/b1.json"
  expect_reject "payer balance below amount" insufficient_funds "$W/b1.json"
fi

# ---- HTTP auth
if [ -n "$TOKEN" ] && [ -f "$W/control.json" ]; then
  code=$(curl -s -o /dev/null -w '%{http_code}' -d @"$W/control.json" "$FAC/verify")
  [ "$code" = 401 ] && ok "no token -> 401" || bad "no token expected 401, got $code"
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer wrong" -d @"$W/control.json" "$FAC/verify")
  [ "$code" = 401 ] && ok "wrong token -> 401" || bad "wrong token expected 401, got $code"
fi

# ---- nothing may have moved
AFTER=$($BIN q bank balances "$PAYTO" --node "$NODE" -o json | jq -c .balances)
echo
echo "payee balance after:  $AFTER"
if [ "$BEFORE" = "$AFTER" ]; then ok "payee balance unchanged: no negative case moved funds"
else bad "payee balance CHANGED ($BEFORE -> $AFTER): a bad payment was settled"; fi

echo
echo "passed=$PASS failed=$FAIL skipped=$SKIP"
[ "$FAIL" -eq 0 ] && [ "$SKIP" -eq 0 ]