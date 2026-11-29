# Acceptance of nvdscan: vulnix 1.12.4's JSON output (vulnix.json, from
# `vulnix -C <system> --json` on a fresh cache with the six yearly feeds
# served from loopback through `--mirror`) against nvdscan's hits on the same
# feeds and derivation files (rust.txt, rust-packages.txt from the `accept`
# example). Hits are compared as a multiset of (name, pname, version, CVEs),
# packages as the set of (name, patches) vulnix's own loader makes.
#
#   python3 -I tests/port/nvd_accept.py <dir>
import collections, json, os, sys, types
D = sys.argv[1]
for name in ("requests", "transaction", "ZODB", "ZODB.FileStorage", "BTrees", "BTrees.OOBTree", "persistent"):
    sys.modules[name] = types.ModuleType(name)
sys.modules["persistent"].Persistent = object
sys.path.insert(0, D + "/vulnix-src")
from vulnix import derivation as vd
v = json.load(open(D + "/vulnix.json"))
a = collections.Counter((h["name"], h["pname"], h["version"], " ".join(sorted(h["affected_by"]))) for h in v)
b = collections.Counter(tuple(l.rstrip("\n").split("\t")) for l in open(D + "/rust.txt"))
print("hits: vulnix", sum(a.values()), "nvdscan", sum(b.values()), "only vulnix", sorted((a - b).elements())[:10], "only nvdscan", sorted((b - a).elements())[:10])
pk = set()
for line in open(D + "/paths.tsv"):
    p, d = line.rstrip("\n").split("\t")
    if d == "-":
        continue
    try:
        x = vd.load(D + "/drv/" + d)
    except vd.SkipDrv:
        continue
    pk.add(f"{x.name}\t{x.patches}")
rk = set(l.rstrip("\n") for l in open(D + "/rust-packages.txt") if l.strip())
print("packages: vulnix", len(pk), "nvdscan", len(rk), "only vulnix", sorted(pk - rk)[:5], "only nvdscan", sorted(rk - pk)[:5])
