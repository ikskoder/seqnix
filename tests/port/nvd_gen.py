# Port check of the name-match scan (crates/nvdscan) against vulnix 1.12.4's
# own code: version comparison, store names, derivation files, the packages
# vulnix makes of them, the CVEs named in patches, single NVD records, whole
# feed documents and scans. Real data first (records from the NVD feeds,
# this machine's derivation files), then copies damaged in every way the
# code has a branch for. For each case vulnix's answer: "OK <json>",
# "SKIP" (vulnix leaves the record out) or "FAIL" (vulnix raises).
#
#   python3 -I tests/port/nvd_gen.py <out dir> <vulnix source dir> <feed.json.gz> <drv dir>
#
# <vulnix source dir> holds the `vulnix` package copied out of the store
# (lib/python3.13/site-packages/vulnix of vulnix 1.12.4). Its database
# modules (ZODB, requests) are replaced by stand-ins: only the parsing and
# matching code runs.
import functools, gzip, json, os, random, sys, types

OUT, SRC, FEED, DRVS = sys.argv[1:5]
random.seed(20261114)

for name in ("requests", "transaction", "ZODB", "ZODB.FileStorage", "BTrees", "BTrees.OOBTree", "persistent"):
    sys.modules[name] = types.ModuleType(name)
sys.modules["persistent"].Persistent = object
sys.modules["BTrees"].OOBTree = sys.modules["BTrees.OOBTree"]
sys.modules["BTrees.OOBTree"].OOBTree = dict
sys.path.insert(0, SRC)
from vulnix import derivation as vd, utils as vu, vulnerability as vv, nvd as vn  # noqa: E402

os.makedirs(OUT, exist_ok=True)
dump = functools.partial(json.dumps, ensure_ascii=True)
cases, expect = [], []


def emit(case, answer):
    cases.append(dump(case))
    expect.append(answer)


# ---------------------------------------------------------------- real data
with gzip.open(FEED, "rt", encoding="utf-8") as f:
    RECORDS = json.load(f)["vulnerabilities"]
DRV_TEXTS = []
for name in sorted(os.listdir(DRVS)):
    with open(os.path.join(DRVS, name), encoding="utf-8") as f:
        DRV_TEXTS.append(f.read())
random.shuffle(DRV_TEXTS)
DRV_TEXTS = DRV_TEXTS[:1500]


def env_of(text):
    return eval(text, {"__builtins__": {}, "Derive": lambda *a: a}, {})[6]


ENVS = [env_of(t) for t in DRV_TEXTS]
NAMES = [v for e in ENVS for k, v in e if k == "name"]
VERSIONS = [v for e in ENVS for k, v in e if k == "version"]
for r in RECORDS[:4000]:
    for conf in r["cve"].get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
                    if k in m:
                        VERSIONS.append(m[k])
                parts = m["criteria"].split(":")
                if len(parts) > 5 and parts[5] not in ("*", "-", ""):
                    VERSIONS.append(parts[5])
WORDS = ["pre", "rc", "alpha", "", "0", "00", "01", "1", "10", "9" * 25, "a", "b", "-", ".", "_", "p1", "é"]


# ---------------------------------------------------------------- versions
def rand_version():
    r = random.random()
    if r < 0.5 and VERSIONS:
        v = random.choice(VERSIONS)
        if random.random() < 0.3:
            v = v + random.choice([".", "-", ""]) + random.choice(WORDS)
        return v
    return "".join(random.choice(WORDS + [".", "-"]) for _ in range(random.randint(0, 5)))


for _ in range(8000):
    a, b = rand_version(), rand_version()
    if random.random() < 0.1:
        b = a
    emit({"fn": "ver", "a": a, "b": b}, "OK " + dump(vu.compare_versions(a, b)))


# ---------------------------------------------------------------- packages
def pkg_answer(env):
    try:
        d = vd.Derive(envVars=env)
    except vd.SkipDrv:
        return "SKIP"
    except Exception:
        return "FAIL"
    return "OK " + dump([d.name, d.pname, d.version, d.patches])


NAME_CHARS = "abcxyz019+-._?="


def rand_name():
    r = random.random()
    if r < 0.5 and NAMES:
        n = random.choice(NAMES)
    else:
        n = "".join(random.choice(NAME_CHARS) for _ in range(random.randint(0, 12)))
    r = random.random()
    if r < 0.05:
        n += "\n"
    elif r < 0.08:
        n = n.replace("-", " -", 1)
    elif r < 0.15:
        n += random.choice([".drv", ".tar.gz", ".patch", ".diff.gz", ".zip", ".tgz"])
    return n


def mutate_env(env):
    env = list(env)
    for _ in range(random.randint(0, 3)):
        op = random.random()
        if op < 0.3:
            env.append(("name", rand_name()))
        elif op < 0.45:
            env = [(k, v) for k, v in env if k != "name"] + ([("name", "")] if random.random() < 0.3 else [])
        elif op < 0.6:
            env.append(("version", random.choice(["", rand_version()])))
        elif op < 0.7:
            env = [(k, v) for k, v in env if k != "version"]
        elif op < 0.85:
            j = random.choice([{"name": rand_name()}, {"name": 5}, {"nam": "x"}, [1], "s", {"name": ""}])
            env.append(("__json", random.choice([json.dumps(j), "{bad", json.dumps(j) + " "])))
        else:
            env.append(("patches", " ".join(random.choice(["/nix/store/x-CVE-2024-1234.patch", "cve-2023-1-fix", "CVE-20245-1", "CVE-2024-", "x"]) for _ in range(random.randint(0, 3)))))
    return env


for env in ENVS:
    emit({"fn": "pkg", "env": env}, pkg_answer(env))
for _ in range(6000):
    env = mutate_env(random.choice(ENVS) if random.random() < 0.7 else [])
    emit({"fn": "pkg", "env": env}, pkg_answer(env))
for _ in range(3000):
    n = rand_name()
    emit({"fn": "split", "name": n}, "OK " + dump(list(vd.split_name(n))))
for _ in range(3000):
    s = "".join(random.choice(["CVE-", "cve-", "Cve-", "2024", "1", "-", "x", " ", "/nix/store/a-", "12345", "CVE-2021-44228"]) for _ in range(random.randint(0, 10)))
    d = vd.Derive(name="x-1", patches=s)
    emit({"fn": "patches", "text": s}, "OK " + dump(sorted(d.applied_patches())))


# ---------------------------------------------------------------- .drv files
def drv_answer(text):
    try:
        d = eval(text, {"__builtins__": {}, "Derive": vd.Derive}, {})
    except vd.SkipDrv:
        return "SKIP"
    except Exception:
        return "FAIL"
    return "OK " + dump([d.name, d.pname, d.version, d.patches])


def aterm(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") + '"'


def write_drv(env, rest):
    return "Derive(" + rest + ",[" + ",".join("(" + aterm(k) + "," + aterm(v) + ")" for k, v in env) + "])"


for text in DRV_TEXTS[:800]:
    emit({"fn": "drv", "text": text}, drv_answer(text))
for text in DRV_TEXTS[800:1500]:
    head = text[: text.rindex(",[(")]
    rest = head[len("Derive("):]
    env = mutate_env(env_of(text))
    if random.random() < 0.3:
        env.append(("x", "".join(random.choice('a"\\\n\r\té') for _ in range(5))))
    t = write_drv(env, rest)
    r = random.random()
    if r < 0.1:
        t = t[: random.randint(0, len(t) - 1)]
    elif r < 0.15:
        t = t + random.choice([" ", "\n", "x", ")"])
    elif r < 0.2:
        t = " " + t
    emit({"fn": "drv", "text": t}, drv_answer(t))


# ---------------------------------------------------------------- records
def node_out(n):
    return [n.product, n.version]


def reduce(item):
    """vulnix's parse of one record with nvdscan's deliberate differences:
    ("skip",), ("fail",) or ("ok", vuln)."""
    try:
        v = vv.Vulnerability.parse(item["cve"])
    except ValueError:
        return ("skip",)
    except Exception:
        return ("fail",)
    if not isinstance(v.cve_id, str):
        return ("fail",)  # deliberate: a kept record whose id is not text
    if any(isinstance(n.version, list) and any(len(b) < 2 for b in n.version) for n in v.nodes):
        return ("fail",)  # deliberate: a one-character bound, where vulnix fails when it is compared
    return ("ok", v)


def rec_answer(item):
    r = reduce(item)
    if r[0] == "skip":
        return "SKIP"
    if r[0] == "fail":
        return "FAIL"
    v = r[1]
    # What nvdscan keeps beyond vulnix: the record's lastModified and its
    # CVSS 3 score as written (a number, not a bool).
    c = item["cve"]
    modified = c.get("lastModified") if isinstance(c.get("lastModified"), str) else ""
    cvss = None
    m = c.get("metrics")
    if isinstance(m, dict):
        key = "cvssMetricV31" if "cvssMetricV31" in m else "cvssMetricV30" if "cvssMetricV30" in m else None
        if key:
            x = m[key][0]["cvssData"]["baseScore"]
            if isinstance(x, (int, float)) and not isinstance(x, bool):
                cvss = json.dumps(x)
    return "OK " + dump([v.cve_id, modified, cvss, [node_out(n) for n in v.nodes]])


ODD = [None, True, False, 0, 7, 7.5, "", "x", [], {}, [1], {"a": 1}, 10 ** 400, "7.5", " 1_0 ", "inf", "-NaN", "1e5", "1__0", "."]


def odd():
    return json.loads(json.dumps(random.choice(ODD)))


def paths(v, at=()):
    yield at
    if isinstance(v, dict):
        for k, x in v.items():
            yield from paths(x, at + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from paths(x, at + (i,))


def get(v, at):
    for k in at:
        v = v[k]
    return v


def criteria_variant(c):
    parts = c.split(":")
    r = random.random()
    if r < 0.2:
        return ":".join(parts[: random.randint(1, 7)])
    if r < 0.4:
        i = random.randint(0, len(parts) - 1)
        parts[i] = random.choice(["*", "-", "", "a", "o", "2.2", "cpe", "1.0", "x\\:y", "\\:\\:"])
        return ":".join(parts)
    if r < 0.5:
        return c.replace(":", "\\:", 1)
    return c + random.choice(["", ":extra", "\\:"])


def mutate_record(rec):
    rec = json.loads(json.dumps(rec))
    cve = rec.get("cve") if isinstance(rec, dict) else None
    if isinstance(cve, dict) and random.random() < 0.15:
        # Branches real records rarely reach: a CVSS 3.0 score only, and
        # descriptions in other languages first.
        m = cve.get("metrics")
        if isinstance(m, dict) and "cvssMetricV31" in m:
            m["cvssMetricV30"] = m.pop("cvssMetricV31")
        cve["descriptions"] = random.choice([
            [{"lang": "es"}],
            [{"lang": "es"}, {"lang": "en", "value": "x"}],
            [{"lang": "es"}, {"lang": "en"}],
            [{"value": "x"}],
            [{"lang": None}],
        ])
    for _ in range(random.randint(1, 3)):
        all_paths = list(paths(rec))
        at = random.choice(all_paths)
        if not at:
            continue
        parent, key = get(rec, at[:-1]), at[-1]
        op = random.random()
        if key == "criteria" and op < 0.6 and isinstance(parent[key], str):
            parent[key] = criteria_variant(parent[key])
        elif op < 0.35:
            parent[key] = odd()
        elif op < 0.5 and isinstance(parent, dict):
            del parent[key]
        elif op < 0.6 and isinstance(parent, list):
            parent.clear()
        elif op < 0.7 and isinstance(parent, dict) and "cpeMatch" not in parent:
            parent[random.choice(["versionStartIncluding", "versionEndExcluding", "versionEndIncluding", "versionStartExcluding", "vulnerable", "lang"])] = json.loads(json.dumps(random.choice(ODD + ["1.2", "", "=3"])))
        elif isinstance(parent, dict) and key == "baseScore":
            parent[key] = odd()
        else:
            parent[key] = odd()
    return rec


WITH_CONF = [r for r in RECORDS if r["cve"].get("configurations")]
for r in random.sample(WITH_CONF, min(4000, len(WITH_CONF))):
    emit({"fn": "rec", "item": r}, rec_answer(r))
for _ in range(16000):
    r = mutate_record(random.choice(WITH_CONF))
    emit({"fn": "rec", "item": r}, rec_answer(r))


# ---------------------------------------------------------------- feeds
def feed_answer(text):
    """Archive.parse, except that a record vulnix fails on is only that
    record lost (deliberate): it replaces an earlier one with its id."""
    try:
        raw = json.loads(text)
        items = raw["vulnerabilities"]
        if not isinstance(items, list):
            if items not in ("", {}):
                return "FAIL"
            items = []
    except Exception:
        return "FAIL"
    entries, at = [], {}
    for e in items:
        r = reduce(e)
        if r[0] == "skip":
            continue
        if r[0] == "ok":
            key, entry = r[1].cve_id, ("ok", r[1])
        else:
            c = e.get("cve") if isinstance(e, dict) else None
            i = c.get("id") if isinstance(c, dict) else None
            key, entry = (i if isinstance(i, str) else ""), ("fail", i if isinstance(i, str) else "")
        if key == "":
            entries.append(entry)
        elif key in at:
            entries[at[key]] = entry
        else:
            at[key] = len(entries)
            entries.append(entry)
    ok = [[v.cve_id, [node_out(n) for n in v.nodes]] for kind, v in entries if kind == "ok"]
    bad = [i for kind, i in entries if kind == "fail"]
    return "OK " + dump([ok, bad])


def small_record():
    r = random.choice(WITH_CONF)
    if random.random() < 0.3:
        r = mutate_record(r)
    r = json.loads(json.dumps(r))
    if random.random() < 0.2 and isinstance(r, dict) and isinstance(r.get("cve"), dict):
        r["cve"]["id"] = random.choice(["CVE-1", "CVE-2", "CVE-3"])
    return r


for _ in range(3000):
    recs = [small_record() for _ in range(random.randint(0, 5))]
    body = json.dumps(recs, indent=random.choice([None, 2]))
    head = ['"format" : "NVD_CVE"', '"n" : 1.5e-3']
    keys = head + ['"vulnerabilities" : ' + body]
    r = random.random()
    if r < 0.1:
        keys.append('"vulnerabilities" : ' + random.choice(["[]", "{}", '""', "null", '{"a":1}', json.dumps([small_record()])]))
    elif r < 0.15:
        keys = head
    random.shuffle(keys)
    text = "{ " + " ,\n ".join(keys) + " }"
    r = random.random()
    if r < 0.05:
        text = text[: random.randint(0, len(text))]
    elif r < 0.1:
        text += random.choice([" x", "\n", " {}", "\t "])
    elif r < 0.12:
        text = random.choice(["[]", "null", '"x"', "{}"])
    emit({"fn": "feed", "text": text, "piece": random.choice([1, 2, 3, 7, 64, 4096, 1 << 20])}, feed_answer(text))


# ---------------------------------------------------------------- scans
class FakeNVD:
    def __init__(self, advisories):
        self.bp = {}
        for vuln in advisories.values():
            if vuln.nodes:
                for prod in (n.product for n in vuln.nodes):
                    self.bp.setdefault(prod, []).append(vuln)

    def by_product(self, product):
        return self.bp.get(product, [])

    affected = vn.NVD.affected


PRODUCTS = []
for r in WITH_CONF[:3000]:
    try:
        v = vv.Vulnerability.parse(r["cve"])
    except ValueError:
        continue
    PRODUCTS.extend((n.product, n.version) for n in v.nodes)


def scan_answer(records, envs):
    advisories = {}
    try:
        for r in records:
            red = reduce(r)
            if red[0] == "ok":
                advisories[red[1].cve_id] = red[1]
            elif red[0] == "fail":
                c = r.get("cve") if isinstance(r, dict) else None
                i = c.get("id") if isinstance(c, dict) else None
                advisories.pop(i if isinstance(i, str) else None, None)
        nvd = FakeNVD(advisories)
        drvs = set()
        for env in envs:
            try:
                drvs.add(vd.Derive(envVars=env))
            except vd.SkipDrv:
                pass
        hits = {}
        for d in drvs:
            vulns = d.check(nvd)
            if vulns:
                hits[d] = vulns
    except Exception:
        return "FAIL"
    items = sorted(hits, key=lambda d: (d.name, d.patches))
    items = sorted(items)
    return "OK " + dump([[d.name, sorted(v.cve_id for v in hits[d])] for d in items])


def bound():
    return random.choice(["", "=", "1", "1.0", "2.5.1", "=2", rand_version()])


for _ in range(3000):
    records, envs = [], []
    for i in range(random.randint(1, 6)):
        product, version = random.choice(PRODUCTS)
        if random.random() < 0.5:
            product = random.choice(["foo", "foo_bar", "Foo-Bar", "foo-bar", product])
        m = {"vulnerable": True}
        if random.random() < 0.4:
            m["criteria"] = f"cpe:2.3:a:v:{product}:{random.choice([rand_version(), '1.0', '*'])}:{random.choice(['*', '-', 'p1'])}:*:*:*:*:*:*"
        else:
            m["criteria"] = f"cpe:2.3:a:v:{product}:*:*:*:*:*:*:*:*"
            for k in random.sample(["versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"], random.randint(0, 3)):
                m[k] = bound()
        records.append({"cve": {"id": f"CVE-2024-{i:04d}", "configurations": [{"nodes": [{"cpeMatch": [m]}]}]}})
        pname = random.choice([product, product.replace("_", "-"), product.upper(), "foo-bar", "Foo-Bar"])
        for _ in range(random.randint(1, 3)):
            v = random.choice([version if isinstance(version, str) else "1.0", rand_version(), "1.0", "2.0", "0.9"]) or "1"
            env = [("name", f"{pname}-{v}" if v[:1].isdigit() else pname)]
            if not v[:1].isdigit():
                env.append(("version", v))
            if random.random() < 0.3:
                env.append(("patches", f"/nix/store/a-CVE-2024-{random.randint(0, 6):04d}.patch"))
            envs.append(env)
    emit({"fn": "scan", "records": records, "envs": envs}, scan_answer(records, envs))

with open(os.path.join(OUT, "cases.txt"), "w") as f:
    f.write("".join(c + "\n" for c in cases))
with open(os.path.join(OUT, "expect.txt"), "w") as f:
    f.write("".join(e + "\n" for e in expect))
print(f"{len(cases)} cases")
