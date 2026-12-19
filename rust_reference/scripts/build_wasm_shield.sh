#!/usr/bin/env bash
# Builds the shield guest reproducibly into dist/ and prints its sha256. Touches nothing else.
# Set PQ_VERIFY=1 to also rebuild from a COPY of the tree in a different directory (BUILD.md requires
# byte-identical output across checkout directories before pinning).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/_wasm_common.sh"
root="$(pq_root)"; out="$root/dist"; mkdir -p "$out"
pq_build "$root" pq-shield-guest "$root/target"
src="$root/target/wasm32-wasip1/wasm/pq_shield_guest.wasm"
cp "$src" "$out/pq_shield_verifier.wasm"
sha="$(sha256sum "$out/pq_shield_verifier.wasm" | cut -d' ' -f1)"
if [ "${PQ_VERIFY:-0}" = 1 ]; then
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  ck="$(pq_checkout_copy "$root" "$tmp")"
  pq_build "$ck" pq-shield-guest "$tmp/t"
  sha2="$(sha256sum "$tmp/t/wasm32-wasip1/wasm/pq_shield_guest.wasm" | cut -d' ' -f1)"
  [ "$sha" = "$sha2" ] || { echo "NOT REPRODUCIBLE: $sha vs $sha2" >&2; exit 1; }
  echo "reproducible build confirmed"
fi
echo "$sha" > "$out/pq_shield_verifier.wasm.sha256"; pq_toolchain > "$out/toolchain.txt"
python3 "$root/scripts/wasm_shape.py" "$out/pq_shield_verifier.wasm"
echo "pq_shield_verifier.wasm sha256=$sha"
