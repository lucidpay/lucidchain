#!/usr/bin/env python3
"""Fails unless Cargo.lock only GAINED entries, and only for the new workspace members."""
import re, sys
ALLOWED_NEW = {"av-shield", "pq-shield-guest"}
def blocks(path):
    out = {}
    for b in re.split(r"\n(?=\[\[package\]\])", open(path).read()):
        if not b.startswith("[[package]]"):
            continue
        g = lambda k: (re.search(rf'^{k} = "(.*)"$', b, re.M) or [None, ""])[1]
        out[(g("name"), g("version"), g("source"))] = b.strip()
    return out
pre, post = blocks(sys.argv[1]), blocks(sys.argv[2])
bad = [k for k in pre if k not in post]
chg = [k for k in pre if k in post and pre[k] != post[k]]
new = sorted(k for k in post if k not in pre)
extra = [k for k in new if k[0] not in ALLOWED_NEW]
for k in bad: print("REMOVED/RE-VERSIONED:", k)
for k in chg: print("CHANGED:", k)
for k in extra: print("UNEXPECTED NEW PACKAGE:", k)
if bad or chg or extra:
    sys.exit(1)
print("lock ok: %d existing entries untouched, new: %s" % (len(pre), [k[0] for k in new]))
