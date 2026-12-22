#!/usr/bin/env bash
# Pays for GET /premium the way an x402 client does: 402, pay, retry.
#   usage: x402-client-e2e.sh send|unshield|shielded
# "send" uses a standard wallet; the other two spend from a shielded wallet.
set -euo pipefail
METHOD=${1:?usage: $0 send|unshield|shielded}
URL=${URL:-http://localhost:8403/premium}
MAX_AMOUNT=${MAX_AMOUNT:-10000}   # spending guard, in uxlcd
CHAIN_ID=${CHAIN_ID:-my-testnet-1}
source ~/tmp_workarea/shield_env.sh
D=$(mktemp -d)
header() { grep -i "^$1:" "$2" | cut -d' ' -f2 | tr -d '\r' | base64 -d; }

curl -sS -D "$D/h402" -o /dev/null "$URL"
header payment-required "$D/h402" > "$D/required.json"
jq --arg m "$METHOD" '.accepts[] | select(.extra.assetTransferMethod==$m)' "$D/required.json" > "$D/offer.json"
[ -s "$D/offer.json" ] || { echo "server does not offer $METHOD"; exit 1; }
f() { jq -r "$1" "$D/offer.json"; }
AMOUNT=$(f .amount); PAYTO=$(f .payTo); PID=$(f .extra.paymentId)
[ "$(f .asset)" = "$DENOM" ] && [ "$(f .network)" = "cosmos:$CHAIN_ID" ] || { echo "wrong asset or network"; exit 1; }
[[ $AMOUNT =~ ^[0-9]{1,18}$ ]] && ((AMOUNT <= MAX_AMOUNT)) || { echo "refusing to pay $AMOUNT"; exit 1; }
echo "402: pay $AMOUNT$DENOM to ${PAYTO:0:48} by $METHOD"
# PAUSE=1 stops here so you can restart the resource server.
[ -z "${PAUSE:-}" ] || read -rp "restart the resource server, then press Enter "

sign() { # <unsigned> <key>
  local acc
  acc=$(lucidchaind q auth account-info "$(lucidchaind keys show "$2" -a)" -o json | jq -r '.info.account_number // "0"')
  lucidchaind tx sign "$1" --from "$2" --chain-id "$CHAIN_ID" --offline --account-number "$acc" \
    --sequence 0 --sign-mode direct > "$D/signed.json"
  lucidchaind tx encode "$D/signed.json" | tr -d '\n' > "$D/tx.b64"
}

if [ "$METHOD" = send ]; then
  lucidchaind tx bank send payer "$PAYTO" "$AMOUNT$DENOM" --unordered --timeout-duration 50s \
    --note "x402:$PID" --gas 1500000 --fees "15000$DENOM" --chain-id "$CHAIN_ID" --generate-only > "$D/unsigned.json"
  sign "$D/unsigned.json" payer
  jq -n --rawfile tx "$D/tx.b64" '{transport:"inline", keyType:"/cosmos.crypto.mldsa65.PubKey", tx:$tx}' > "$D/payload.json"
else
  shield_vars
  lucidchaind q txs --query "message.action='/lucidchain.shield.v1.MsgShieldedTransfer'" \
    --limit 100 --page 1 -o json > "$D/history.json"
  if [ "$METHOD" = shielded ]; then
    cmd=(transfer --to "$PAYTO" --disclosure-out "$D/disclosure.json")
  else
    cmd=(unshield --recipient "$PAYTO")
  fi
  $SW "${cmd[@]}" --seed-file $SEED --chain-id "$CHAIN" --denom $DENOM --asset-id $ASSET_ID \
    --submitter "$SUB" --amount "$AMOUNT" --anchor "$ANCHOR" \
    --tx-fee $TXFEE --gas $GAS --prover $PROVER --payment-id "$PID" --timeout 50s \
    --out "$D/unsigned.json" "$D/history.json"
  sign "$D/unsigned.json" $KEY
  jq -n --rawfile tx "$D/tx.b64" '{tx:$tx}' > "$D/upload.json"
  REF=$(curl -fsS -H "Authorization: Ticket $(f .extra.uploadTicket)" --data-binary @"$D/upload.json" "$(f .extra.uploadUrl)" | jq -r .ref)
  jq -n --arg ref "$REF" '{transport:"reference", keyType:"/cosmos.crypto.mldsa65.PubKey", ref:$ref}' > "$D/payload.json"
  if [ "$METHOD" = shielded ]; then
    jq --slurpfile d "$D/disclosure.json" '.disclosure=$d[0]' "$D/payload.json" > "$D/p" && mv "$D/p" "$D/payload.json"
  fi
fi

jq -c -n --slurpfile o "$D/offer.json" --slurpfile p "$D/payload.json" --slurpfile r "$D/required.json" \
  '{x402Version:2, resource:$r[0].resource, accepted:$o[0], payload:$p[0]}' > "$D/payment.json"
printf 'PAYMENT-SIGNATURE: %s' "$(base64 -w0 "$D/payment.json")" > "$D/sig"

pay() { curl -sS -D "$D/$1.h" -o "$D/$1.body" -w '%{http_code}' -H @"$D/sig" "$URL"; }
for try in paid replay; do
  code=$(pay "$try")
  # An unresolved payment is retried with the SAME signature, never paid again.
  for _ in 1 2 3; do
    grep -qi '^retry-after:' "$D/$try.h" || break
    sleep 5; code=$(pay "$try")
  done
  echo "$try: HTTP $code $(cat "$D/$try.body")"
  grep -qi '^payment-response:' "$D/$try.h" && header payment-response "$D/$try.h" && echo
done
echo "expected: paid 200, replay 402"
