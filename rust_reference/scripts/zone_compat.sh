#!/usr/bin/env bash
# av-zone backward-compatibility gate for the av-shield merge.
#   scripts/zone_compat.sh record   run ONCE on the PRE-merge commit: lock, feature tree, toolchain,
#                                   zone guest hash, and the bytes of every zone fixture proof
#   scripts/zone_compat.sh check    run on the merged tree; exits non-zero on the first regression
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/_wasm_common.sh"
root="$(pq_root)"; base="$root/.compat"; cd "$root"
zone_wasm() { echo "$1/wasm32-wasip1/wasm/pq_verifier_guest.wasm"; }
go_pin() { grep -oE '^const pqWasmPinnedImageHex = "[0-9a-f]{64}"' "$root/../x/proofs/verifiers/pq_wire.go" | grep -oE '[0-9a-f]{64}'; }
fixture_hashes() { ( cd "$1" && sha256sum -- * | sort -k2 ); }
N=11

case "${1:-check}" in
record)
  mkdir -p "$base"
  cp Cargo.lock "$base/Cargo.lock.pre"
  cargo tree -e features -p av-zone > "$base/av-zone.features"
  [ -f rust-toolchain.toml ] || echo "WARNING: no rust-toolchain.toml in $root (BUILD.md says to pin it)" >&2
  pq_toolchain > "$base/toolchain.txt"
  pq_build "$root" pq-verifier-guest "$root/target"
  sha256sum "$(zone_wasm "$root/target")" | cut -d' ' -f1 > "$base/zone.wasm.sha256"
  # gen_fixtures uses fixed test entropy, so zone proofs are byte-deterministic: record every byte.
  rm -rf "$base/zone_fixtures"
  cargo run --release --locked -p pq-verifier-guest --example gen_fixtures -- "$base/zone_fixtures"
  fixture_hashes "$base/zone_fixtures" > "$base/zone_fixtures.sha256"
  echo "recorded: zone guest $(cat "$base/zone.wasm.sha256") (Go pin: $(go_pin)), $(wc -l < "$base/zone_fixtures.sha256") fixture files"
  ;;
check)
  [ -d "$base" ] || { echo "run '$0 record' on the pre-merge commit first" >&2; exit 1; }
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

  echo "0/$N toolchain identical to the one the baseline was recorded with"
  [ -f rust-toolchain.toml ] || { echo "rust-toolchain.toml missing: pin the exact rustc (BUILD.md)" >&2; exit 1; }
  diff -u "$base/toolchain.txt" <(pq_toolchain) >&2 || { echo "rustc differs from the recorded one: wasm bytes may change for reasons unrelated to the merge" >&2; exit 1; }

  echo "1/$N Cargo.lock is additive (only av-shield and pq-shield-guest are new)"
  python3 scripts/lock_additive.py "$base/Cargo.lock.pre" Cargo.lock

  echo "2/$N av-zone feature tree unchanged"
  diff -u "$base/av-zone.features" <(cargo tree -e features -p av-zone) >&2

  echo "3/$N zone guest, built from a COPY of the tree in another directory, equals the recorded hash AND the Go pin"
  ck="$(pq_checkout_copy "$root" "$tmp")"
  pq_build "$ck" pq-verifier-guest "$tmp/t"
  got="$(sha256sum "$(zone_wasm "$tmp/t")" | cut -d' ' -f1)"
  [ "$got" = "$(cat "$base/zone.wasm.sha256")" ] || { echo "zone guest hash changed: $got" >&2; exit 1; }
  [ "$got" = "$(go_pin)" ] || { echo "zone guest differs from the Go pin $(go_pin)" >&2; exit 1; }

  echo "4/$N zone fixture proofs are byte-identical to the recorded ones (prover, FRI and AIR unchanged)"
  cargo run --release --locked -p pq-verifier-guest --example gen_fixtures -- "$tmp/zf"
  diff -u "$base/zone_fixtures.sha256" <(fixture_hashes "$tmp/zf") >&2

  echo "5/$N zone tamper-and-fuzz harness on those fixtures"
  cargo run --release --locked -p pq-verifier-guest --example flips -- "$tmp/zf" 200

  echo "6/$N av-zone and zone guest tests, debug AND release (release: the verifier itself must reject cheating traces)"
  cargo test --locked -p av-zone -p pq-verifier-guest
  cargo test --locked --release -p av-zone -p pq-verifier-guest

  echo "7/$N av-shield and shield guest tests, debug AND release (includes the shield vk_id pin)"
  cargo test --locked -p av-shield -p pq-shield-guest
  cargo test --locked --release -p av-shield -p pq-shield-guest

  echo "8/$N shield guest: build, ABI shape identical to zone's (Go checkShape)"
  pq_build "$ck" pq-shield-guest "$tmp/t"
  python3 scripts/wasm_shape.py "$(zone_wasm "$tmp/t")" --same-as "$tmp/t/wasm32-wasip1/wasm/pq_shield_guest.wasm"
  python3 scripts/wasm_shape.py "$tmp/t/wasm32-wasip1/wasm/pq_shield_guest.wasm"

  echo "9/$N shield tamper-and-fuzz harness"
  cargo run --release --locked -p pq-shield-guest --example gen_fixtures -- "$tmp/sf"
  cargo run --release --locked -p pq-shield-guest --example flips -- "$tmp/sf" 200

  echo "10/$N no testkit, no getrandom in the shield guest's normal+build graph (dev-deps excluded)"
  g="$(cargo tree -e normal,build,features -p pq-shield-guest)"
  ! grep -q 'feature "testkit"' <<<"$g" || { echo "testkit feature is enabled in the guest graph" >&2; exit 1; }
  ! grep -qi getrandom <<<"$g" || { echo "getrandom entered the shield guest graph" >&2; exit 1; }

  echo "11/$N shield guest identical when built from the original checkout path"
  pq_build "$root" pq-shield-guest "$root/target"
  [ "$(sha256sum "$tmp/t/wasm32-wasip1/wasm/pq_shield_guest.wasm" | cut -d' ' -f1)" = "$(sha256sum "$root/target/wasm32-wasip1/wasm/pq_shield_guest.wasm" | cut -d' ' -f1)" ] \
    || { echo "shield guest differs between checkout directories" >&2; exit 1; }
  echo "ALL GATES PASSED"
  ;;
*) echo "usage: $0 record|check" >&2; exit 2 ;;
esac
