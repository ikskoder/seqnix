# The measurement behind the wording classifier's bounds
# (wording::WORDING_NO_BELOW, config::Classifier::threshold), repeated for a
# model or provider: before a new model is recommended or made the default,
# and after a change of WORDING_QUESTION, a bound or WIDE.
#
# The set: every text of a tracker copy that the tool would ask about (the
# wide filter, the text form and the digest of wording.rs; with the tool's
# wording.json the digests are checked against the stored ones), plus the
# NVD texts of known compromised releases and two that are not (POSITIVE,
# NEGATIVE). Tracker texts are taken for ordinary: any of them above the
# "no" bound is printed to be read by hand. The question, the control texts,
# the bounds and the provider's request are read from the Rust sources, so
# they cannot drift from what the tool sends.
#
# This sends every text to the provider under the key: run it where the key
# file is. Nothing here reads what is installed, and it writes only into
# <out>. Every answer is written at once, so a run that stops goes on where
# it stopped.
#
#   python3 -I tests/port/calibrate.py set    <out> <issues.json> [wording.json]
#   python3 -I tests/port/calibrate.py score  <out> <provider> <key file or -> <model> [--url URL]
#   python3 -I tests/port/calibrate.py report <out> <model> [<model to compare with>]
import hashlib, json, os, re, sys, time, urllib.error, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "crates", "seqnix", "src")

# The record says the release itself was compromised. Each text was read by
# hand on 2026-12-20. CVE-2024-4978 is the borderline one ("contains a
# malicious binary").
POSITIVE = ["CVE-2024-3094", "CVE-2024-4978", "CVE-2023-29059", "CVE-2011-2523", "CVE-2010-2075",
            "CVE-2019-15224", "CVE-2019-13354", "CVE-2019-10842", "CVE-2025-30066", "CVE-2025-30154",
            "CVE-2024-54134", "CVE-2025-10894"]
# The record does not say so. CVE-2019-15107: the Webmin release was in fact
# backdoored, but its record names only a command injection.
NEGATIVE = ["CVE-2019-15107", "CVE-2018-1000006"]

# The two patterns as tests/port/phrase_gen.py holds them (checked there
# against wording.rs by `just port-phrases`).
WIDE_RE = re.compile(r"backdoor|malicious|malware|trojan|compromised|supply[- ]chain|tamper(ed|ing)|CWE-50[67]|CWE-51[0-2]", re.I)
MAL_RE = re.compile(
    r"backdoor|embedded malicious code|malicious code (was|has been|were) (added|inserted|introduced|injected|included)"
    r"|(inserted|injected|introduced|contains?|containing) malicious code"
    r"|supply[- ]chain (attack|compromise)|compromised (release|tarball|maintainer account|package|version)"
    r"|trojani[sz]ed", re.I)


def source(name):
    with open(os.path.join(SRC, name), encoding="utf-8") as f:
        return f.read()


def const(text, name):
    m = re.search(r"pub const " + name + r": (?:&str|f64) = (\"(?:[^\"\\]|\\.)*\"|[0-9.]+);", text)
    if not m:
        sys.exit(f"{name} not found in the sources")
    return json.loads(m.group(1)) if m.group(1).startswith('"') else float(m.group(1))


CLS, WRD, CFG = source("classifier.rs"), source("wording.rs"), source("config.rs")
QUESTION = const(CLS, "WORDING_QUESTION")
CANARY_YES, CANARY_NO = const(CLS, "WORDING_CANARY_YES"), const(CLS, "WORDING_CANARY_NO")
YES_ABOVE, CONTROL_NO_BELOW = const(CLS, "WORDING_YES_ABOVE"), const(CLS, "WORDING_CONTROL_NO_BELOW")
NO_BELOW = const(WRD, "WORDING_NO_BELOW")
m = re.search(r"key_file: String::new\(\),\s*threshold: ([0-9.]+),", CFG)
THRESHOLD = float(m.group(1)) if m else sys.exit("the default threshold not found in config.rs")


def spec(provider):
    for block in re.findall(r"ClassifierSpec \{(.*?)\}", CFG, re.S):
        f = dict(re.findall(r"(\w+): (\"[^\"]*\"|Some\(\"[^\"]*\"\)|None|true|false),", block))
        if f.get("name") == f'"{provider}"':
            val = lambda k: None if f[k] == "None" else json.loads(f[k].removeprefix("Some(").removesuffix(")"))
            return {k: val(k) for k in ("url", "header", "prefix", "text", "model")}
    sys.exit(f"no provider {provider} in config.rs")


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:24]


def build_set(out, issues_path, wording_path=None):
    issues = json.load(open(issues_path, encoding="utf-8"))["issues"]
    stored = json.load(open(wording_path, encoding="utf-8"))["answers"] if wording_path else None
    field = lambda s, k: s.get(k) if isinstance(s.get(k), str) else ""
    rows, seen = [], set()
    for it in sorted(issues.values(), key=lambda it: (it["created"], it["code"]), reverse=True):
        for s in it.get("sug") or []:
            if "desc" not in s:
                continue
            text = f"{field(s, 'title')} {field(s, 'desc')}"
            h = digest(text)
            if WIDE_RE.search(text) and h not in seen:
                seen.add(h)
                rows.append({"id": h, "src": "tracker", "issue": it["code"], "text": text})
    if stored is not None:
        missing = sum(1 for r in rows if r["id"] not in stored)
        print(f"{len(rows)} tracker texts, {missing} of them not in wording.json", file=sys.stderr)
        if missing == len(rows) and rows:
            sys.exit("no digest matches wording.json: the text form differs from the tool's")
    nvd = os.path.join(out, "nvd")
    os.makedirs(nvd, exist_ok=True)
    for cve in POSITIVE + NEGATIVE:
        path = os.path.join(nvd, cve + ".json")
        if not os.path.exists(path):
            req = urllib.request.Request(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}",
                                         headers={"User-Agent": "seqnix-calibrate/1"})
            try:
                data = urllib.request.urlopen(req, timeout=30).read()
            except Exception as e:
                sys.exit(f"{cve}: could not fetch from NVD ({type(e).__name__}), run again later")
            with open(path + ".part", "wb") as f:
                f.write(data)
            os.replace(path + ".part", path)
            time.sleep(7)  # NVD allows 5 requests in 30 seconds without a key
        vulns = json.load(open(path, encoding="utf-8")).get("vulnerabilities") or []
        if not vulns:
            sys.exit(f"{cve}: NVD has no record")
        text = next(d["value"] for d in vulns[0]["cve"]["descriptions"] if d["lang"] == "en")
        rows.append({"id": cve, "src": "nvd", "text": text})
    rows += [{"id": "control-yes", "src": "control", "text": CANARY_YES},
             {"id": "control-no", "src": "control", "text": CANARY_NO}]
    with open(os.path.join(out, "set.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            r["mal_re"] = bool(MAL_RE.search(r["text"]))
            f.write(json.dumps(r) + "\n")
    print(f"{len(rows)} texts in {out}/set.jsonl", file=sys.stderr)


def ask(sp, url, key, model, text):
    body = json.dumps({"model": model, sp["text"]: text,
                       "questions": {"q": {"type": "noul", "instructions": QUESTION}}}).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "seqnix/1"}
    if key:
        headers[sp["header"]] = sp["prefix"] + key
    try:
        raw = urllib.request.urlopen(urllib.request.Request(url, data=body, method="POST", headers=headers), timeout=30).read()
    except urllib.error.HTTPError as e:
        return None, f"status {e.code}"
    except Exception as e:
        return None, type(e).__name__
    try:
        obj = json.loads(raw)
        if "answers" not in obj and isinstance(obj.get("result"), dict):
            obj = obj["result"]
        p = obj["answers"]["q"]["noul"]
    except Exception:
        return None, "not a probability"
    if isinstance(p, bool) or not isinstance(p, (int, float)) or not 0 <= p <= 1:
        return None, "not a probability"
    return float(p), None


def score(out, provider, key_file, model, url=None):
    sp = spec(provider)
    url = url or sp["url"]
    if not url:
        sys.exit(f"{provider} needs --url, the address of your endpoint")
    key = None if key_file == "-" else open(os.path.expanduser(key_file), encoding="utf-8").read().strip()
    rows = [json.loads(l) for l in open(os.path.join(out, "set.jsonl"), encoding="utf-8")]
    rows.sort(key=lambda r: r["src"] != "control")  # the controls first: a wrong model stops at once
    path = os.path.join(out, "answers.jsonl")
    done = set()
    if os.path.exists(path):
        for l in open(path, encoding="utf-8"):
            a = json.loads(l)
            if a["p"] is not None:
                done.add((a["model"], a["id"]))
    fails = asked = 0
    with open(path, "a", encoding="utf-8") as f:
        for r in rows:
            if (model, r["id"]) in done:
                continue
            p, err = ask(sp, url, key, model, r["text"])
            f.write(json.dumps({"model": model, "id": r["id"], "p": p, "err": err}) + "\n")
            f.flush()
            asked += 1
            if err:
                fails += 1
                print(f"{r['id']}: {err}", file=sys.stderr)
                if fails >= 5:
                    sys.exit("five failures, stopped (run again to go on)")
            elif r["id"] == "control-yes" and p < YES_ABOVE or r["id"] == "control-no" and p > CONTROL_NO_BELOW:
                sys.exit(f"{model} answered {p:.3f} to {r['id']}: the tool would not use its answers")
            time.sleep(0.15)
    print(f"{model}: {asked} asked, {fails} failed", file=sys.stderr)


def report(out, models):
    rows = {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(out, "set.jsonl"), encoding="utf-8")}
    got = {}
    for l in open(os.path.join(out, "answers.jsonl"), encoding="utf-8"):
        a = json.loads(l)
        if a["p"] is not None:
            got[(a["model"], a["id"])] = a["p"]
    missing = [(m, i) for m in models for i in rows if (m, i) not in got]
    if missing:
        sys.exit(f"{len(missing)} answers missing, run score again first (e.g. {missing[0][0]} {missing[0][1]})")
    band = lambda p: "no" if p <= NO_BELOW else ("yes" if p >= THRESHOLD else "unsure")
    cell = lambda i: "  ".join(f"{got[(m, i)]:.3f} {band(got[(m, i)]):6}" for m in models)
    print(f"bounds: no <= {NO_BELOW}, yes >= {THRESHOLD} (default threshold); models: {', '.join(models)}")
    for title, ids in (("controls", ["control-yes", "control-no"]), ("compromised releases", POSITIVE),
                       ("not compromised", NEGATIVE)):
        print(f"\n{title}")
        for i in ids:
            print(f"  {i:18} {cell(i)}  pattern={'hit' if rows[i]['mal_re'] else '-'}")
    tracker = [i for i, r in rows.items() if r["src"] == "tracker"]
    print(f"\ntracker texts: {len(tracker)}")
    for m in models:
        ps = sorted(got[(m, i)] for i in tracker) or [0.0]
        q = lambda f: ps[min(len(ps) - 1, int(f * len(ps)))]
        print(f"  {m}: max {ps[-1]:.3f}, 99% {q(0.99):.3f}, median {q(0.5):.3f}, above the no bound {sum(p > NO_BELOW for p in ps)}")
    wrong = [i for i in POSITIVE if any(got[(m, i)] <= NO_BELOW for m in models)]
    read = [i for i in tracker if any(got[(m, i)] > NO_BELOW for m in models)]
    changed = [i for i in rows if len({band(got[(m, i)]) for m in models}) > 1]
    print(f"\ncompromised releases a model calls a confident no: {wrong or 'none'}")
    print(f"answers that change band between the models: {changed or 'none'}")
    print(f"tracker texts above the no bound, to read by hand: {len(read)}")
    for i in read:
        print(f"  {i} {rows[i]['issue']} {cell(i)}\n    {rows[i]['text'][:400]}")


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) in (3, 4) and a[0] == "set":
        build_set(*a[1:])
    elif len(a) in (5, 7) and a[0] == "score" and (len(a) == 5 or a[5] == "--url"):
        score(a[1], a[2], a[3], a[4], a[6] if len(a) == 7 else None)
    elif len(a) in (3, 4) and a[0] == "report":
        report(a[1], [m for m in a[2:] if m])
    else:
        sys.exit(__doc__ or "see the comment at the top of tests/port/calibrate.py")
