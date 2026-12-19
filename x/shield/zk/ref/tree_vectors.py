import sys; sys.path.insert(0, ".")
from poseidon2_bb16 import compress
D = 32
Z = [[0]*8]
for h in range(D): Z.append(compress(Z[h], Z[h]))
def leaf(i): return [1000*i + k + 1 for k in range(8)]
class Tree:  # mirrors av-shield/src/tree.rs
    def __init__(s): s.nodes = {}; s.n = 0
    def node(s, l, i): return s.nodes.get((l, i), Z[l])
    def append(s, lf):
        idx = s.n; s.n += 1; s.nodes[(0, idx)] = lf; cur = lf
        for h in range(D):
            i = idx >> h; sib = s.node(h, i ^ 1)
            cur = compress(cur, sib) if i & 1 == 0 else compress(sib, cur)
            s.nodes[(h+1, i >> 1)] = cur
        return idx
    def root(s): return s.node(D, 0)
    def path(s, idx): return [s.node(h, (idx >> h) ^ 1) for h in range(D)]
t = Tree(); roots = {}
for i in range(10):
    t.append(leaf(i)); roots[i+1] = t.root()
fmt = lambda d: "{" + ", ".join(map(str, d)) + "}"
print("zero0", fmt(Z[0])); print("zero1", fmt(Z[1])); print("zero32", fmt(Z[32]))
for n in (1, 2, 3, 10): print(f"root{n}", fmt(roots[n]))
print("path3_level0", fmt(t.path(3)[0])); print("path3_level31", fmt(t.path(3)[31]))
