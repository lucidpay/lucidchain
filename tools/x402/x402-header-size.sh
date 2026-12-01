#!/usr/bin/env bash
# Finds, for ONE hop (CDN, reverse proxy, load balancer, resource server), the
# largest PAYMENT-SIGNATURE header it lets through, and compares that with the
# real header sizes of your classic and ML-DSA payments.
#
# Run it once per hop, against a URL that goes through that hop:
#   ./x402-header-size.sh https://api.example.com/premium            # via CDN/proxy
#   ./x402-header-size.sh http://10.0.0.5:3000/premium               # resource server direct
#
# Optional:
#   HEADER=PAYMENT-SIGNATURE      header name (v1 used X-PAYMENT)
#   CURL_OPTS="--http1.1"         repeat with --http2 : limits differ per protocol
#   CLASSIC_REQ=payer-classic.req.json  PQ_REQ=payer-pq.req.json
#                                 request files written by x402-e2e.sh, used to
#                                 compute the REAL header lengths
#
# The test value is junk ('A' repeated, valid base64 characters). A hop that
# rejects on size answers differently from the baseline (typically 400, 413,
# 414, 431 or 494, often with a "header too large" body). Nothing is paid.
set -uo pipefail

URL=${1:?usage: $0 <url>}
HEADER=${HEADER:-PAYMENT-SIGNATURE}
CURL_OPTS=${CURL_OPTS:-}
CLASSIC_REQ=${CLASSIC_REQ:-payer-classic.req.json}
PQ_REQ=${PQ_REQ:-payer-pq.req.json}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT

# Real header = base64 of the JSON PaymentPayload (that is what x402 v2 sends).
real_len() {
  [ -f "$1" ] || { echo ""; return; }
  jq -c .paymentPayload "$1" | tr -d '\n' | base64 -w0 | wc -c
}
CLASSIC_LEN=$(real_len "$CLASSIC_REQ"); PQ_LEN=$(real_len "$PQ_REQ")
echo "target:   $URL"
echo "header:   $HEADER   curl opts: ${CURL_OPTS:-<default>}"
echo "real header length  classic: ${CLASSIC_LEN:-unknown}   ML-DSA: ${PQ_LEN:-unknown}   (bytes of header VALUE)"
echo "  (if you adopt the v2 envelope with 'accepted' and 'resource', add roughly 700 bytes)"
echo

probe() { # probe <value-length> -> prints "<status>|<server>|<first body chars>"
  local n=$1 v code server body
  v=$(head -c "$n" /dev/zero | tr '\0' 'A')
  code=$(curl -sS -m 20 $CURL_OPTS -o "$W/body" -D "$W/hdr" -w '%{http_code}' \
         -H "$HEADER: $v" "$URL" 2>"$W/err") || { echo "000|curl-error|$(head -c 80 "$W/err")"; return; }
  server=$(grep -i '^server:' "$W/hdr" | head -1 | cut -d' ' -f2- | tr -d '\r')
  body=$(head -c 80 "$W/body" | tr '\n\r' '  ')
  echo "$code|${server:--}|$body"
}

BASE=$(probe 100)
BASE_CODE=${BASE%%|*}
echo "baseline (100 bytes): $BASE"
echo
printf '%-8s %-6s %-22s %s\n' "bytes" "status" "server" "note"

LARGEST_OK=0; LIMIT_HIT=""
SIZES=(1000 4000 7000 8000 8190 8192 9000 10000 11000 12000 14000 16000 16500 20000 32000)
[ -n "$CLASSIC_LEN" ] && SIZES+=("$CLASSIC_LEN")
[ -n "$PQ_LEN" ] && SIZES+=("$PQ_LEN")
for n in $(printf '%s\n' "${SIZES[@]}" | sort -n | uniq); do
  r=$(probe "$n"); code=${r%%|*}; rest=${r#*|}; server=${rest%%|*}; body=${rest#*|}
  tag=""
  [ "$n" = "$CLASSIC_LEN" ] && tag=" <== real classic header"
  [ "$n" = "$PQ_LEN" ] && tag=" <== real ML-DSA header"
  if [ "$code" = "$BASE_CODE" ]; then
    LARGEST_OK=$n; printf '%-8s %-6s %-22s ok%s\n' "$n" "$code" "$server" "$tag"
  else
    [ -z "$LIMIT_HIT" ] && LIMIT_HIT=$n
    printf '%-8s %-6s %-22s REJECTED (baseline %s): %s%s\n' "$n" "$code" "$server" "$BASE_CODE" "$body" "$tag"
  fi
done

echo
echo "largest header value that passed: $LARGEST_OK bytes"
[ -n "$LIMIT_HIT" ] && echo "first size rejected:              $LIMIT_HIT bytes"
verdict() { # verdict <label> <len>
  [ -z "$2" ] && return
  if [ "$LARGEST_OK" -ge "$2" ]; then echo "  OK    $1 header ($2 bytes) fits through this hop"
  else echo "  FAIL  $1 header ($2 bytes) does NOT fit through this hop"; fi
}
verdict "classic" "$CLASSIC_LEN"; verdict "ML-DSA" "$PQ_LEN"
echo
echo "Note: the baseline status could itself be a size rejection if the hop is very strict;"
echo "if every row looks identical and rejected, try a smaller baseline or a different URL."