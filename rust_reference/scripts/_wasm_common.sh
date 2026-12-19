# Sourced. Same RUSTFLAGS and cargo invocation as build_wasm.sh, so hashes are comparable with the Go pin.
# Never writes into the Go tree: only build_wasm.sh (zone) is allowed to rewrite pq_wire.go.
pq_root() { cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd; }
pq_flags() { # $1 = root
  echo "--remap-path-prefix=$1=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rustc-sysroot"
}
pq_build() { # $1 root, $2 package, $3 target dir
  ( cd "$1" && RUSTFLAGS="$(pq_flags "$1")" CARGO_TARGET_DIR="$3" \
      cargo build -p "$2" --target wasm32-wasip1 --profile wasm --locked )
}

# Copies the workspace (minus build outputs) to a fresh directory, so a build can be repeated from a
# DIFFERENT checkout path, as BUILD.md requires before pinning. Echoes the new root.
pq_checkout_copy() { # $1 root, $2 dest dir
  mkdir -p "$2/ck" && ( cd "$1" && tar --exclude=./target --exclude=./dist --exclude=./.compat -cf - . ) | tar -xf - -C "$2/ck"
  echo "$2/ck"
}
# Toolchain identity: the wasm bytes depend on the exact rustc, so it is recorded and compared.
pq_toolchain() { rustc -Vv | grep -E '^(release|commit-hash|host|LLVM version):' ; }
