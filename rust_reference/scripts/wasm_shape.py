#!/usr/bin/env python3
"""Mirrors the Go transport's checkShape (pq_wasm_transport.go + pq_wasm_shims.go) without wasm tooling.
Requires: imports are EXACTLY the four shim functions with the shim signatures; exports are exactly
memory, alloc(i32)->i32, verify_frame(i32,i32)->i32; no imported memory. Usage:
  wasm_shape.py guest.wasm [--same-as other.wasm]     (--same-as also compares the start-section flag)"""
import sys
I32 = 0x7f
IMPORTS = {"environ_sizes_get": ([I32, I32], [I32]), "environ_get": ([I32, I32], [I32]),
           "fd_write": ([I32] * 4, [I32]), "proc_exit": ([I32], [])}
EXPORTS = {"alloc": ([I32], [I32]), "verify_frame": ([I32, I32], [I32])}
SHIM = "wasi_snapshot_preview1"
def leb(b, i):
    r = s = 0
    while True:
        x = b[i]; i += 1; r |= (x & 0x7f) << s; s += 7
        if not x & 0x80: return r, i
def name(b, i):
    n, i = leb(b, i); return b[i:i + n].decode(), i + n
def parse(path):
    b = open(path, "rb").read()
    assert b[:4] == b"\0asm" and b[4:8] == b"\1\0\0\0", "not a wasm module"
    types, imps, funcs, exps, start, i = [], [], [], [], False, 8
    while i < len(b):
        sid = b[i]; size, j = leb(b, i + 1); end = j + size
        if sid == 8: start = True
        if sid == 1:
            n, j = leb(b, j)
            for _ in range(n):
                assert b[j] == 0x60; j += 1
                p, j = leb(b, j); ps = list(b[j:j + p]); j += p
                r, j = leb(b, j); rs = list(b[j:j + r]); j += r
                types.append((ps, rs))
        elif sid == 2:
            n, j = leb(b, j)
            for _ in range(n):
                m, j = name(b, j); nm, j = name(b, j); kind = b[j]; j += 1
                assert kind == 0, "imported non-function (%s.%s): the guest must define its own memory" % (m, nm)
                t, j = leb(b, j); imps.append((m, nm, t))
        elif sid == 3:
            n, j = leb(b, j)
            for _ in range(n):
                t, j = leb(b, j); funcs.append(t)
        elif sid == 7:
            n, j = leb(b, j)
            for _ in range(n):
                nm, j = name(b, j); kind = b[j]; j += 1; idx, j = leb(b, j); exps.append((nm, kind, idx))
        i = end
    return types, imps, funcs, exps, start
def check(path):
    types, imps, funcs, exps, start = parse(path)
    got = {}
    for m, nm, t in imps:
        assert m == SHIM, "unexpected import module %s" % m
        assert nm not in got, "duplicate import %s" % nm
        got[nm] = types[t]
    assert sorted(got) == sorted(IMPORTS), "imports must be exactly %s, got %s" % (sorted(IMPORTS), sorted(got))
    for nm, sig in IMPORTS.items():
        assert got[nm] == sig, "import %s has signature %s, want %s" % (nm, got[nm], sig)
    fexp = {n: idx for n, k, idx in exps if k == 0}
    assert sorted(fexp) == sorted(EXPORTS), "function exports must be exactly %s, got %s" % (sorted(EXPORTS), sorted(fexp))
    allfn = [t for _, _, t in imps] + funcs
    for nm, sig in EXPORTS.items():
        assert types[allfn[fexp[nm]]] == sig, "export %s has the wrong signature" % nm
    mems = [n for n, k, _ in exps if k == 2]
    assert mems == ["memory"], "must export exactly one memory named memory, got %s" % mems
    assert all(k in (0, 2) for _, k, _ in exps), "unexpected non-function/memory export"
    return start
s = check(sys.argv[1]); print("shape ok (start section: %s)" % s)
if "--same-as" in sys.argv:
    o = check(sys.argv[sys.argv.index("--same-as") + 1])
    assert s == o, "start-section presence differs between the two guests"
    print("both guests have the identical import/export shape")
