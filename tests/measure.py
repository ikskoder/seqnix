"""What one check costs on data of a real machine's size, offline: the
fixture world of the scenarios (tests/test_scenarios.py, Env) grown to the
sizes seen on a desktop NixOS (two channel indexes of 150 000 packages, 4000
installed paths, a 90-day tracker window of 1300 issues, KEV, EPSS with
300 000 scores, an NVD copy of 430 000 records and a derivation per installed
package), with an update wait of 3 days and a lock of two pins: five releases
of 150 000 packages each are read (the newest and the one 5 days old of each
channel, and a pin 20 days old), one pin being the release 5 days old. Then a first check (everything downloaded, the NVD copy built) and
the check of the next day, each with what it reports about itself (`cost` in
the status: time, CPU, its memory peak, disk written) and the size of the
state and cache folders. `just measure`; nothing leaves the machine.

Synthetic data: the names are made up, the sizes and shapes are real. The
numbers say where the tool spends, and whether a change made it cheaper.
"""
import gzip
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("scenarios", os.path.join(HERE, "test_scenarios.py"))
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)

PACKAGES = 150_000
INSTALLED = 4000
ISSUES = 1300
KEV = 1800
EPSS = 300_000
NVD = 430_000
# Records in the NVD changes feed: 2000 is a week of them; MEASURE_CHANGES
# makes the changes part as large as late in a 90-day round.
CHANGES = int(os.environ.get("MEASURE_CHANGES", "2000"))
# The releases of the two channels, as the scenarios name them: the newest,
# the one 5 days old (the update wait's) and a pin 20 days old.
S_PIN, S_MID, S_NEW = "nixos-26.05.100.aaaaaaaaaaaa", "nixos-26.05.200.ffffffffffff", "nixos-26.05.300.cccccccccccc"
U_PIN, U_MID, U_NEW = sc.U_PIN, sc.U_MID, sc.U_NEW


def write_json_gz(path, head, records):
    """A feed as the NVD publishes it, written record by record."""
    with gzip.open(path, "wt", compresslevel=1) as f:
        f.write(json.dumps(head)[:-1] + ', "vulnerabilities": [')
        for i, r in enumerate(records):
            if i:
                f.write(",")
            f.write(json.dumps(r))
        f.write("]}")


def build(e):
    stamp = sc.stamp
    names = [f"pkg{i:06d}" for i in range(PACKAGES)]

    def index(minor):
        pkgs = {n: {"name": f"{n}-1.{(i + minor) % 7}"} for i, n in enumerate(names)}
        pkgs.update({a: {"name": nv} for a, nv in sc.INDEX.items()})
        return {"version": 2, "packages": pkgs}
    for ch in ("nixos-26.05", "nixos-unstable"):
        e.put(f"pkg-{ch}.json", index(0))
    for minor, release in enumerate((S_MID, S_PIN, U_MID), start=1):
        e.put(f"pkg-release-{release}.json", index(minor))
    # The bucket's list: one file serves both series, each channel keeps its own.
    sc.release_list(e, [(S_PIN, 20), (S_MID, 5), (S_NEW, 1)])
    when = lambda ago: (sc.NOW - sc.timedelta(days=ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    extra = "".join(f"<Contents><Key>fixture/{n}</Key><LastModified>{when(a)}</LastModified><Size>3500</Size></Contents>"
                    for n, a in ((U_PIN, 20), (U_MID, 5), (U_NEW, 1)))
    path = os.path.join(e.fx, "releases-list.xml")
    with open(path, encoding="utf-8") as f:
        xml = f.read()
    with open(path, "w", encoding="utf-8") as f:
        f.write(xml.replace("</ListBucketResult>", extra + "</ListBucketResult>"))
    with open(os.path.join(e.fx, "pkg-nixos-unstable.release"), "w") as f:
        f.write(U_NEW)

    def node(ref, release):
        return {"original": {"ref": ref}, "locked": {"rev": release.rsplit(".", 1)[1] + "0" * 28, "lastModified": 1790000000}}
    lock = sc.write_lock(e, {"nixpkgs": node("nixos-26.05", S_PIN), "nixpkgs-unstable": node("nixos-unstable", U_MID)})
    e.inventory = list(sc.INVENTORY) + [f"{n}-1.{i % 7}" for i, n in enumerate(names[:INSTALLED])]
    e.issues = []
    for i in range(ISSUES):
        n = names[(i * 37) % INSTALLED]
        e.issues.append(sc.issue(100 + i, f"CVE-2026-{1000 + i:05d}", n, ["<1.3"], "1.2", created=-(i * 89 / ISSUES) - 0.01))
    e.issues.sort(key=lambda x: x["created_at"], reverse=True)
    e.kev = [sc.kev_entry(f"CVE-2020-{i:05d}", "Vendor", f"product{i}", "Example", added=-(i % 400)) for i in range(KEV)]
    e.write()
    # The tracker in pages of ten, newest first, as its API gives them.
    for p in range(0, ISSUES, 10):
        e.put(f"tracker-p{p // 10 + 1}.json", {"count": ISSUES, "results": e.issues[p:p + 10]})
    rows = [f"#model_version:v1,score_date:{stamp()}", "cve,epss,percentile"]
    rows += [f"CVE-2026-{i:05d},0.0{i % 97:02d}00,0.5" for i in range(EPSS)]
    with gzip.open(os.path.join(e.fx, "epss.csv.gz"), "wt") as f:
        f.write("\n".join(rows) + "\n")
    year = sc.NOW.year
    per_year = NVD // (year - 2001)
    for y in range(2002, year + 1):
        write_json_gz(os.path.join(e.fx, f"nvd-nvdcve-2.0-{y}.json.gz"), {"totalResults": per_year},
                      (sc.nvd_rec(f"CVE-{y}-{i:06d}", f"product{(i * 13) % 50000}", end_excl="2.0", ago=40) for i in range(per_year)))
    changes = [sc.nvd_rec(f"CVE-{year}-9{i:05d}", f"product{i}", end_excl="2.0", ago=i % 7) for i in range(CHANGES)]
    # The tracker's CVEs have NVD records too: the ranges the matching reads.
    changes += [sc.nvd_rec(f"CVE-2026-{1000 + i:05d}", names[(i * 37) % INSTALLED], end_excl="1.3", ago=i % 7) for i in range(ISSUES)]
    e.put("nvd-nvdcve-2.0-modified.json.gz", {"totalResults": len(changes), "vulnerabilities": changes})
    drvs = os.path.join(e.root, "drvs")
    os.makedirs(drvs, exist_ok=True)
    for i, n in enumerate(names[:INSTALLED]):
        nv = f"{n}-1.{i % 7}"
        with open(os.path.join(drvs, f"{chr(97 + i % 26) * 6}{i:06d}-{nv}.drv"), "w") as fh:
            fh.write(f'Derive([("out","/nix/store/x-{nv}","","")],[],[],"x","/b",[],[("name","{nv}"),("patches","")])')
    e.put("config.json", {"channels": {"stable": "nixos-26.05", "unstable": "nixos-unstable"}, "update_delay_days": 3,
                          "lock_file": lock, "lock_inputs": {"stable": "nixpkgs", "unstable": "nixpkgs-unstable"}})
    return {"SEQNIX_TEST_DERIVATIONS": drvs}


def size_mb(path):
    if os.path.isfile(path):
        return os.path.getsize(path) / 1048576
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total / 1048576


def run(e, label, extra, *args):
    t = time.time()
    r = subprocess.run([sc.TOOL, "check", "--quiet", *args], env=e.env(extra=extra), capture_output=True, text=True, timeout=3600)
    wall = time.time() - t
    cost = e.status().get("cost", {})
    full = e.status().get("last_success") == e.status().get("last_attempt")
    print(f"{label:28} {wall:6.1f} s wall, CPU {cost.get('cpu_s', '?')} s, memory peak {cost.get('peak_mb', '?')} MB, "
          f"written {cost.get('written_mb', '?')} MB, state {size_mb(e.state):.1f} MB, cache {size_mb(os.path.join(e.root, 'cache')):.1f} MB"
          f"{'' if full else ', not a full check'}{'' if r.returncode == 0 else ', exit ' + str(r.returncode)}")
    if r.returncode not in (0, 1):
        print(r.stderr[-2000:], file=sys.stderr)
    if os.environ.get("MEASURE_VERBOSE"):
        for name, row in sorted(e.status().get("sources", {}).items()):
            print(f"    {name}: {'ok' if row.get('ok') else 'FAILED'} {row.get('detail') or row.get('error')}")
        print("    findings:", len(e.findings()))


def main():
    e = sc.Env()
    try:
        t = time.time()
        extra = build(e)
        print(f"fixtures made in {time.time() - t:.0f} s: {PACKAGES} packages x 2 channels, {len(e.inventory)} installed, "
              f"{ISSUES} issues, {KEV} KEV, {EPSS} EPSS, {NVD} NVD records")
        run(e, "first check", dict(extra, SEQNIX_TEST_NOW=sc.stamp(0)), "--name-match", "now")
        run(e, "the next day", dict(extra, SEQNIX_TEST_NOW=sc.stamp(1)))
        run(e, "a retry the same day", dict(extra, SEQNIX_TEST_NOW=sc.stamp(1.1)))
        run(e, "3 days later, NVD scan due", dict(extra, SEQNIX_TEST_NOW=sc.stamp(3)))
        run(e, "a week later, feeds as before", dict(extra, SEQNIX_TEST_NOW=sc.stamp(8)))
        cache = os.path.join(e.root, "cache")
        print("    the package indexes in the cache: " + ", ".join(
            f"{n} {size_mb(os.path.join(cache, n)):.1f} MB" for n in sorted(os.listdir(cache))
            if n in ("pkgindex.json", "pins.json", "index")))
        t = time.time()
        e.run("html")
        page = os.path.join(e.state, 'report.html')
        print(f"{'report':28} {time.time() - t:6.1f} s, {os.path.getsize(page) / 1048576 if os.path.exists(page) else 0:.1f} MB")
    finally:
        shutil.rmtree(e.root, ignore_errors=True)


main()
