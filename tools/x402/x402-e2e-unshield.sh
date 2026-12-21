#!/usr/bin/env bash
# One x402 payment from shielded notes: build, sign, upload, /verify, /settle.
# Needs a funded shielded note, and a facilitator with "flows": ["send","unshield"].
set -euo pipefail
source ~/tmp_workarea/shield_env.sh
FAC=${FAC:-http://localhost:8402}
TOKEN=${X402_FACILITATOR_TOKEN:?set X402_FACILITATOR_TOKEN}
AMOUNT=${AMOUNT:-1000}
KEYTYPE=/cosmos.crypto.mldsa65.PubKey
PID="e2e-unshield-$(date +%s)"
D=$(mktemp -d)
shield_vars
PAYTO=$(lucidchaind keys show payee -a)
ACCNUM=$(lucidchaind q auth account-info "$SUB" -o json | jq -r '.info.account_number // "0"')
lucidchaind q txs --query "message.action='/lucidchain.shield.v1.MsgShieldedTransfer'" \
  --limit 100 --page 1 -o json > "$D/history.json"
before=$(lucidchaind q bank balances "$PAYTO" -o json | jq -c .balances)

$SW unshield --seed-file $SEED --chain-id "$CHAIN" --denom $DENOM --asset-id $ASSET_ID \
  --submitter "$SUB" --recipient "$PAYTO" --amount "$AMOUNT" --anchor "$ANCHOR" \
  --tx-fee $TXFEE --gas $GAS --prover $PROVER --payment-id "$PID" --timeout 50s \
  --out "$D/unsigned.json" "$D/history.json"
lucidchaind tx sign "$D/unsigned.json" --from $KEY --chain-id "$CHAIN" \
  --offline --account-number "$ACCNUM" --sequence 0 --sign-mode direct > "$D/signed.json"

# The tx is too large for a command-line argument, so it goes through files.
lucidchaind tx encode "$D/signed.json" | tr -d '\n' > "$D/tx.b64"
jq -n --rawfile tx "$D/tx.b64" '{tx: $tx}' > "$D/upload.json"
auth=(-H "Authorization: Bearer $TOKEN")
REF=$(curl -fsS "${auth[@]}" --data-binary @"$D/upload.json" "$FAC/upload" | jq -r .ref)
echo "uploaded, ref=$REF"

jq -n --arg ref "$REF" --arg kt "$KEYTYPE" --arg net "cosmos:$CHAIN" --arg payto "$PAYTO" \
  --arg pid "$PID" --arg amt "$AMOUNT" --arg denom "$DENOM" '{
  x402Version: 2,
  paymentPayload: {x402Version: 2, scheme: "exact", network: $net,
    payload: {transport: "reference", keyType: $kt, ref: $ref}},
  paymentRequirements: {scheme: "exact", network: $net, amount: $amt, asset: $denom,
    payTo: $payto, maxTimeoutSeconds: 60, extra: {flow: "unshield", paymentId: $pid}}}' > "$D/req.json"

for step in verify settle settle verify; do
  echo "--- /$step"
  curl -sS "${auth[@]}" --data-binary @"$D/req.json" "$FAC/$step"
done
echo "expected: valid, success, already_settled, then invalid"
echo "payee before: $before"
echo "payee after:  $(lucidchaind q bank balances "$PAYTO" -o json | jq -c .balances)"
echo "files kept in $D"