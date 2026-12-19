"""Reference Poseidon2 (BabyBear, width 16, x^7, RF=8, RP=13) transcribed from Plonky3 0.8.0 sources
(p3-baby-bear/src/poseidon2.rs, p3-monty-31/src/poseidon2.rs, p3-poseidon2/src/external.rs).
Used only to verify the Go port against Rust known answers."""
import re
P = 2013265921
import glob, os, sys
def _find_source():
    """p3-baby-bear 0.8.0's poseidon2.rs: $P3_BABY_BEAR_SRC, else the cargo registry (run `cargo fetch` first)."""
    env = os.environ.get("P3_BABY_BEAR_SRC")
    if env:
        return env
    home = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))
    hits = sorted(glob.glob(os.path.join(home, "registry", "src", "*", "p3-baby-bear-0.8.0", "src", "poseidon2.rs")))
    if not hits:
        sys.exit("p3-baby-bear-0.8.0 source not found: run `cargo fetch` in rust_reference/ or set P3_BABY_BEAR_SRC=<path to poseidon2.rs>")
    return hits[0]
src = open(_find_source()).read()
def grab(name):
    i = src.index("pub const " + name)
    j = src.index("pub const ", i + 10) if "pub const " in src[i + 10:] else len(src)
    j2 = src.index("pub fn ", i)
    end = min(j, j2)
    return [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", src[i:end])]
EI = grab("BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL"); EF = grab("BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL"); IN = grab("BABYBEAR_POSEIDON2_RC_16_INTERNAL")
assert len(EI) == 64 and len(EF) == 64 and len(IN) == 13, (len(EI), len(EF), len(IN))
EI = [EI[16*i:16*i+16] for i in range(4)]; EF = [EF[16*i:16*i+16] for i in range(4)]
inv = lambda x: pow(x, P - 2, P)
def mat4(x):
    t01 = x[0] + x[1]; t23 = x[2] + x[3]; t0123 = t01 + t23
    t01123 = t0123 + x[1]; t01233 = t0123 + x[3]
    x[3] = (t01233 + 2 * x[0]) % P; x[1] = (t01123 + 2 * x[2]) % P
    x[0] = (t01123 + t01) % P;      x[2] = (t01233 + t23) % P
def mds_light(s):
    for c in range(0, 16, 4):
        ch = s[c:c+4]; mat4(ch); s[c:c+4] = ch
    sums = [sum(s[j + k] for j in range(0, 16, 4)) % P for k in range(4)]
    for i in range(16): s[i] = (s[i] + sums[i % 4]) % P
def sbox(x): return pow(x, 7, P)
def internal_mul(s, full_sum):
    d = lambda k: pow(inv(2), k, P)
    s[1] = (s[1] + full_sum) % P
    s[2] = (2 * s[2] + full_sum) % P
    s[3] = (s[3] * inv(2) + full_sum) % P
    s[4] = (full_sum + 3 * s[4]) % P
    s[5] = (full_sum + 4 * s[5]) % P
    s[6] = (full_sum - s[6] * inv(2)) % P
    s[7] = (full_sum - 3 * s[7]) % P
    s[8] = (full_sum - 4 * s[8]) % P
    s[9] = (s[9] * d(8) + full_sum) % P
    s[10] = (s[10] * d(2) + full_sum) % P
    s[11] = (s[11] * d(3) + full_sum) % P
    s[12] = (s[12] * d(27) + full_sum) % P
    s[13] = (full_sum - s[13] * d(8)) % P
    s[14] = (full_sum - s[14] * d(4)) % P
    s[15] = (full_sum - s[15] * d(27)) % P
def permute(state):
    s = [x % P for x in state]
    mds_light(s)
    for rc in EI:
        s = [sbox((a + b) % P) for a, b in zip(s, rc)]; mds_light(s)
    for rc in IN:
        s[0] = sbox((s[0] + rc) % P)
        part = sum(s[1:]) % P; full = (part + s[0]) % P
        s[0] = (part - s[0]) % P
        internal_mul(s, full)
    for rc in EF:
        s = [sbox((a + b) % P) for a, b in zip(s, rc)]; mds_light(s)
    return s
# --- sponge helpers, mirroring av-shield hash.rs ---
RATE = 8
def fresh(domain): s = [0] * 16; s[RATE] = domain; return s
def absorb(s, block):
    for i, b in enumerate(block): s[i] = (s[i] + b) % P
    return permute(s)
DOM_PK, DOM_NOTE, DOM_NF = 0x41565301, 0x41565302, 0x41565303
def derive_pk(sk): return absorb(fresh(DOM_PK), sk)[:8]
def nullifier(sk, rho): return absorb(absorb(fresh(DOM_NF), sk), rho)[:8]
def compress(l, r): return permute(list(l) + list(r))[:8]
def limbs(v): return [(v >> (16 * j)) & 0xffff for j in range(4)]
def note_commitment(pk, value, asset, rho, rand):
    s = fresh(DOM_NOTE)
    for i in range(7): s[RATE + 1 + i] = rand[i]
    s = absorb(s, pk); s = absorb(s, rho)
    b3 = limbs(value) + [asset] + list(rand[7:]); return absorb(s, b3)[:8]
if __name__ == "__main__":
    SK = [1,2,3,4,5,6,7,8]; RHO = [11,12,13,14,15,16,17,18]; RAND = [21,22,23,24,25,26,27,28,29,30]
    KAT_PK = [321859570, 1538464872, 1051911368, 1200107489, 1948552753, 834593280, 1720972006, 1185051296]
    KAT_CM = [1961785245, 1569181139, 1653362951, 1291979543, 561627228, 1832239701, 565104843, 1603162131]
    KAT_NF = [1677154158, 352795829, 822030736, 305751121, 807805123, 393623291, 1939762237, 1963270819]
    KAT_NODE = [492048464, 957876581, 320475571, 999460487, 445725888, 614870340, 198459373, 206981892]
    pk = derive_pk(SK)
    for name, got, want in [("pk", pk, KAT_PK), ("cm", note_commitment(pk, 5, 1, RHO, RAND), KAT_CM),
                            ("nf", nullifier(SK, RHO), KAT_NF), ("node", compress(RHO, pk), KAT_NODE)]:
        print(f"{name:5}", "MATCH" if got == want else f"MISMATCH got={got}")
