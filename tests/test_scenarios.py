#!/usr/bin/env python3
"""End-to-end scenarios against generated fixtures. No network, no real state.

Each scenario is something the tool must get right to be worth trusting, and
most of them were first found as real defects. Fixtures are generated with
today's dates, because the tool rejects stale feeds.

Run: python3 -I tests/test_scenarios.py   (exit code 0 = all passed)
"""

import base64
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
# The tool is the release binary that `cargo build --release` leaves in the
# target directory. SEQNIX_TEST_TOOL points the scenarios at another one: the
# way to see a scenario fail against a copy in which its rule is broken on
# purpose.
TARGET = os.environ.get("CARGO_TARGET_DIR") or os.path.join(HERE, "..", "target")
TOOL = os.path.abspath(os.environ.get("SEQNIX_TEST_TOOL") or os.path.join(TARGET, "release", "seqnix"))
NOW = datetime.now(timezone.utc)


def day(delta=0):
    return (NOW + timedelta(days=delta)).strftime("%Y-%m-%d")


def stamp(delta=0):
    return (NOW + timedelta(days=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def issue(n, cve, attr, constraints, snapshot, title="Example issue", created=-2):
    return {
        "code": f"NIXPKGS-2026-{n:04d}", "title": title, "status": "A", "created_at": stamp(created),
        "github_issue": {"number": 1000 + n, "state": "ISSUE_OPENED", "closed_by": []},
        "suggestions": [{
            "cve_id": cve, "title": title,
            "metrics": [{"base_score": 9.8, "base_severity": "CRITICAL", "vector_string": "CVSS:3.1/AV:N/AC:L"}],
            "packages": {attr: {"branches": {"release-26.05": {"version": snapshot, "status": "unknown"}}}},
            "affected_products": [{"name": attr, "version_constraints": [["affected", c] for c in constraints], "cpes": []}],
        }],
    }


def kev_entry(cve, vendor, product, name, added=-5, due=None):
    e = {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": name,
         "dateAdded": day(added), "knownRansomwareCampaignUse": "Unknown"}
    if due is not None:
        e["dueDate"] = day(due)
    return e


KERNEL_RECORD = {"containers": {"cna": {"affected": [
    {"defaultStatus": "unaffected", "versions": [{"version": "abc", "lessThan": "def", "status": "affected", "versionType": "git"}]},
    {"defaultStatus": "affected", "versions": [
        {"version": "3.9", "status": "affected"},
        {"version": "0", "lessThan": "3.9", "status": "unaffected", "versionType": "semver"},
        {"version": "6.18.33", "lessThanOrEqual": "6.18.*", "status": "unaffected", "versionType": "semver"},
        {"version": "7.1", "lessThanOrEqual": "*", "status": "unaffected", "versionType": "original_commit_for_fix"},
    ]},
]}}}

INVENTORY = ["foo-1.2.0", "bar-1.0", "openssh-10.6p1", "openssl-3.5.9", "curl-8.23.0", "glibc-2.42-103",
             "systemd-260.5", "bash-5.3", "coreutils-9.8", "polkit-1.pam", "unit-foo.service"]
INDEX = {"foo": "foo-1.2.1", "bar": "bar-1.0", "openssh": "openssh-10.6p2", "openssl": "openssl-3.5.10",
         "curl": "curl-8.23.0", "glibc": "glibc-2.42-103", "systemd": "systemd-260.5", "bash": "bash-5.3",
         "coreutils": "coreutils-9.8"}


class Env:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="seqnix-test-")
        self.fx = os.path.join(self.root, "fx")
        self.state = os.path.join(self.root, "state")
        self.bin = os.path.join(self.root, "bin")
        self.log = os.path.join(self.root, "notify.log")
        os.makedirs(self.fx)
        os.makedirs(self.bin)
        with open(os.path.join(self.bin, "notify-send"), "w") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "---CALL---" "$@" >> "$NOTIFY_LOG"\nexit "${NOTIFY_RC:-0}"\n')
        os.chmod(os.path.join(self.bin, "notify-send"), 0o755)
        self.issues = [
            issue(1, "CVE-2026-0001", "foo", ["<1.2.1"], "1.2.0"),
            issue(2, "CVE-2026-0002", "bar", ["<2.0"], "1.0"),
            issue(3, "CVE-2026-0003", "openssh", ["=<10.6"], "10.6p1"),
        ]
        self.kev = [kev_entry("CVE-2026-0001", "Example", "Foo", "Example Foo Vulnerability"),
                    kev_entry("CVE-2026-9001", "Linux", "Kernel", "Linux Kernel Example Vulnerability")]
        self.inventory = list(INVENTORY)
        self.write()
        self.put("config.json", {"channels": {"stable": "nixos-26.05"}, "hints": {"update": "UPDATE-HINT"}})

    def put(self, name, obj):
        with open(os.path.join(self.fx, name), "w", encoding="utf-8") as f:
            json.dump(obj, f)

    def tracker(self, issues, server=NOW):
        # A write models a batch of edits unless an issue gives its own time.
        self.put("tracker.json", [dict({"updated_at": stamp()}, **it) for it in issues])
        with open(os.path.join(self.fx, "tracker.date"), "w") as f:
            f.write(format_datetime(server, usegmt=True))

    def write(self):
        self.tracker(self.issues)
        self.put("kev.json", {"dateReleased": stamp(), "count": len(self.kev), "vulnerabilities": self.kev})
        rows = [f"#model_version:v1,score_date:{stamp()}", "cve,epss,percentile"]
        rows += [f"CVE-2026-000{i},0.00100,0.10000" for i in range(1, 4)]
        with gzip.open(os.path.join(self.fx, "epss.csv.gz"), "wt") as f:
            f.write("\n".join(rows) + "\n")
        self.put("kernel-CVE-2026-9001.json", KERNEL_RECORD)
        if not os.path.exists(os.path.join(self.fx, "pkg-nixos-26.05.json")):
            self.put("pkg-nixos-26.05.json", {"version": 2, "packages": {a: {"name": n} for a, n in INDEX.items()}})
        with open(os.path.join(self.root, "inventory.txt"), "w") as f:
            f.write("\n".join(self.inventory) + "\n")

    def env(self, kernel="6.18.59", extra=None):
        env = {
            "PATH": self.bin + ":" + os.environ.get("PATH", ""), "HOME": self.root, "NO_COLOR": "1",
            "SEQNIX_STATE": self.state, "SEQNIX_CACHE": os.path.join(self.root, "cache"),
            "SEQNIX_TEST_FIXTURES": self.fx, "SEQNIX_TEST_KERNEL": kernel,
            "SEQNIX_TEST_INVENTORY": os.path.join(self.root, "inventory.txt"),
            "SEQNIX_CONFIG": os.path.join(self.fx, "config.json"), "NOTIFY_LOG": self.log,
        }
        env.update(extra or {})
        return env

    def run(self, *args, kernel="6.18.59", extra=None):
        env = self.env(kernel, extra)
        return subprocess.run([TOOL, *args], env=env, capture_output=True, text=True, timeout=120)

    def run_tty(self, *args, extra=None):
        """The tool with its output on a terminal (a pty), as a person runs
        it: what it wrote there, control characters included."""
        import pty
        master, slave = pty.openpty()
        p = subprocess.Popen([TOOL, *args], env=self.env(extra=extra), stdout=slave, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        os.close(slave)
        chunks = []
        while True:
            try:
                b = os.read(master, 65536)
            except OSError:  # EIO: the tool closed the terminal
                break
            if not b:
                break
            chunks.append(b)
        os.close(master)
        p.wait(timeout=120)
        return b"".join(chunks).decode("utf-8", "replace")

    def check(self, **kw):
        r = self.run("check", "--name-match", "skip", "--quiet", **kw)
        return r

    def findings(self):
        with open(os.path.join(self.state, "findings.json"), encoding="utf-8") as f:
            return list(json.load(f)["findings"].values())

    def find(self, pname):
        hits = [f for f in self.findings() if f["pname"] == pname]
        assert hits, f"no finding for {pname}: {[f['pname'] for f in self.findings()]}"
        return hits[0]

    def status(self):
        with open(os.path.join(self.state, "status.json"), encoding="utf-8") as f:
            return json.load(f)

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            return f.read().split("---CALL---\n")[1:]

    def clear_calls(self):
        if os.path.exists(self.log):
            os.unlink(self.log)

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


def t_baseline(e):
    r = e.check()
    assert r.returncode == 0, r.stderr
    foo = e.find("foo")
    assert foo["level"] == "critical" and foo["type"] == "exploited", foo["level"]
    assert foo["id"] == "SQ-0001" and "SQ-0001 · CRIT · foo" in e.run("show", "1").stdout, "a bare number finds the finding"
    assert ": open; this does not mean it is fixed" in e.run("show", "1").stdout, "the tracker sends the GitHub state as one word"
    assert e.find("bar")["level"] == "info"
    ssh = e.find("openssh")
    assert ssh["level"] == "info" and ssh["confidence"] == "version-unknown", "'through 10.6' vs 10.6p1 must be unknown, not unaffected"
    assert e.status().get("last_success"), "a clean run must count as a full check"
    calls = e.calls()
    assert len(calls) == 1 and "foo 1.2.0" in calls[0] and "CVE-2026-0001" in calls[0], calls
    assert "bar" not in calls[0] and "Example" not in calls[0], "only exploited findings and only tool-made text may be notified"
    assert not [f for f in e.findings() if f["pname"] in ("polkit", "unit")], "config files are not packages"


def t_second_run_is_silent(e):
    e.check()
    e.clear_calls()
    e.check()
    assert e.calls() == [], "nothing new, nothing to say"


def t_kernel_rule(e):
    e.check()
    r = e.check(kernel="6.18.30")
    assert r.returncode == 0
    k = e.find("linux")
    assert k["level"] == "critical" and k["kernel_fixed"] == "6.18.33", k
    e.check(kernel="6.18.59")
    assert e.find("linux")["state"] == "resolved"


def t_dead_source_is_not_clean(e):
    e.check()
    before = e.status()["last_success"]
    os.rename(os.path.join(e.fx, "kev.json"), os.path.join(e.fx, "kev.off"))
    r = e.check()
    assert r.returncode == 0
    st = e.status()
    assert st["sources"]["KEV"]["ok"] is False
    assert st["last_success"] == before, "a run with a dead source is not a full check"
    assert e.find("foo")["state"] == "open"


def t_one_kernel_record_missing_fails_the_source(e):
    with open(os.path.join(e.fx, "kernel-CVE-2026-9001.json"), "w") as f:
        f.write("oops")
    e.check(kernel="6.18.30")
    st = e.status()
    assert st["sources"]["kernel"]["ok"] is False and not st.get("last_success")


def t_kernel_records_are_read_again_alike_whatever_the_kernel(e):
    """Every KEV kernel record is read again daily: re-reading only the ones
    that affect this machine's kernels told kernel.org which exploited bugs
    are open here. A record that cannot be read again is used while it is
    younger than 90 days."""
    def reads():
        path = os.path.join(e.fx, "requests.log")
        return [u for u in open(path).read().split() if "/vulns.git/" in u] if os.path.exists(path) else []

    at = lambda d: {"SEQNIX_TEST_NOW": stamp(d)}
    e.check(kernel="6.18.30", extra=at(0))  # affected
    assert len(reads()) == 1
    e.check(kernel="6.18.59", extra=at(0.5))
    assert len(reads()) == 1, "read again only once it is a day old"
    e.check(kernel="6.18.59", extra=at(1))  # not affected: read again all the same
    assert len(reads()) == 2, reads()
    with open(os.path.join(e.fx, "kernel-CVE-2026-9001.json"), "w") as f:
        f.write("oops")
    e.check(kernel="6.18.30", extra=at(2))
    assert len(reads()) == 3
    row = e.status()["sources"]["kernel"]
    assert row["ok"] is True and "could not be read again" in row["detail"], row
    assert e.find("linux")["state"] == "open", "the kept record still judges"
    # kernel.org down for every record: after three failures in a row nothing
    # more is asked in that run (a server that hangs costs the time limit of
    # each request), and the kept records stand in.
    extra_cves = [f"CVE-2026-90{n:02d}" for n in range(10, 15)]
    for c in extra_cves:
        e.kev.append(kev_entry(c, "Linux", "Kernel", "Linux Kernel Example Vulnerability"))
    e.write()
    for c in extra_cves:
        e.put(f"kernel-{c}.json", KERNEL_RECORD)
    e.check(kernel="6.18.30", extra=at(2.1))
    assert e.status()["sources"]["kernel"]["ok"] is True
    before = len(reads())
    for c in ["CVE-2026-9001"] + extra_cves:
        with open(os.path.join(e.fx, f"kernel-{c}.json"), "w") as f:
            f.write("oops")
    e.check(kernel="6.18.30", extra=at(3.2))
    assert len(reads()) - before == 3, reads()[before:]
    row = e.status()["sources"]["kernel"]
    assert row["ok"] is True and "6 of them could not be read again" in row["detail"], row
    for c in extra_cves:  # back, but not CVE-2026-9001
        e.put(f"kernel-{c}.json", KERNEL_RECORD)
    path = os.path.join(e.state, "kernel.json")
    with open(path, encoding="utf-8") as f:
        k = json.load(f)
    k["records"]["CVE-2026-9001"]["fetched"] = stamp(3.3 - 91)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(k, f)
    e.check(kernel="6.18.30", extra=at(3.3))
    assert e.status()["sources"]["kernel"]["ok"] is False, "a record kept 90 days is not trusted longer"


def t_text_to_share_says_ignored_but_not_why(e):
    """The reason of an ignore is the reader's own words: `show` has it, the
    export and the report's copy text say only that it is ignored."""
    e.check()
    ssh = e.find("openssh")
    assert e.run("ignore", ssh["id"], "--reason", "ZZWHY my own note").returncode == 0
    assert "ZZWHY" in e.run("show", ssh["id"]).stdout
    out = e.run("export", "--all").stdout
    assert "Ignored (set on" in out and "ZZWHY" not in out, out
    e.run("html")
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', fh.read(), re.S).group(1))
    card = next(x for x in data["findings"] if x["id"] == ssh["id"])
    assert "Ignored (set on" in card["md"] and "ZZWHY" not in card["md"], card["md"]
    assert dict(card["lines"]).get("Ignored", "").startswith("ZZWHY my own note"), ("the page itself shows the reason", card["lines"])


def t_update_resolves_without_a_phantom(e):
    e.check()
    e.clear_calls()
    e.inventory = [x for x in e.inventory if x != "foo-1.2.0"] + ["foo-1.2.1"]
    e.write()
    e.check()
    assert e.find("foo")["state"] == "resolved"
    assert e.calls() == []
    assert not [f for f in e.findings() if f["state"] == "open" and f["level"] in ("high", "critical")]


def t_ignore_until_it_gets_worse(e):
    e.check()
    ssh = e.find("openssh")
    r = e.run("ignore", ssh["id"], "--reason", "accepted")
    assert r.returncode == 0, r.stderr
    e.clear_calls()
    e.check()
    assert e.calls() == []
    e.kev.append(kev_entry("CVE-2026-0003", "OpenBSD", "OpenSSH", "OpenSSH Example", added=0))
    e.write()
    e.check()
    assert e.find("openssh")["level"] == "high", "in KEV with an unconfirmed version is high, never silent"
    assert len(e.calls()) == 1 and ssh["id"] in e.calls()[0]


def t_family_card_names_programs_not_versions(e):
    # The rows of a family are programs that carry their own copy of the
    # engine: "Installed" over them read as versions of Chromium. A KEV entry
    # matched to one package by name keeps "Installed".
    e.inventory += ["google-chrome-156.0.8078.73", "electron-42.11.18"]
    e.kev.append(kev_entry("CVE-2026-0007", "Google", "Chromium", "Google Chromium Use-After-Free Vulnerability", added=0))
    e.kev.append(kev_entry("CVE-2026-0008", "OpenBSD", "OpenSSH", "OpenSSH Example", added=0))
    e.write()
    r = e.check()
    assert r.returncode == 0, r.stderr
    fams = [f for f in e.findings() if f["source"] == "kev-family"]
    many = [f for f in fams if len(f["members"]) > 1]
    one = [f for f in fams if f["members"] == ["openssh"]]
    assert len(many) == 1 and len(one) == 1, [(f["pname"], f["members"]) for f in fams]
    out = e.run("show", many[0]["id"]).stdout
    line = next((l for l in out.split("\n") if l.startswith("  Programs that contain it: ")), "")
    assert "google-chrome 156.0.8078.73 (unknown)" in line and "electron 42.11.18 (unknown)" in line, out
    assert "Installed:" not in out, out
    out = e.run("show", one[0]["id"]).stdout
    assert "  Installed: openssh 10.6p1 (unknown)\n" in out and "Programs that" not in out, out


def t_old_kev_entry_counts_as_new_until_its_due_date(e):
    """Where no version can be judged (a browser engine), a KEV entry
    counts only while it is new: 30 days after it was added, or until the
    date CISA gives for the fix (`dueDate`) when that is later. An older
    entry must not fire against a browser installed with the fix."""
    e.inventory += ["google-chrome-156.0.8078.73"]
    e.kev.append(kev_entry("CVE-2026-0007", "Google", "Chromium", "Google Chromium Use-After-Free Vulnerability", added=-40, due=-19))
    e.kev.append(kev_entry("CVE-2026-0009", "Google", "Chromium", "Google Chromium Type Confusion Vulnerability", added=-40, due=5))
    e.write()
    e.check()
    fams = sorted(c["id"] for f in e.findings() if f["source"] == "kev-family" for c in f["cves"])
    assert fams == ["CVE-2026-0009"], fams


def t_undelivered_notification_is_retried(e):
    e.check(extra={"NOTIFY_RC": "1"})
    e.clear_calls()
    r = e.run("check", "--only-if-due", "--name-match", "skip", "--quiet")
    assert r.returncode == 0
    assert len(e.calls()) == 1, "a finding made before the desktop was up must be delivered on the next tick"
    e.clear_calls()
    e.run("check", "--only-if-due", "--name-match", "skip", "--quiet")
    assert e.calls() == []


def t_failing_checks_are_retried_less_and_less_often(e):
    # KEV stays down: no check is full. The timer ticks every few hours, and
    # each retry downloads everything again, so the wait doubles: 2 h after
    # the first, 4 h after the second, then 8 h, 16 h, at most 20 h.
    os.remove(os.path.join(e.fx, "kev.json"))
    tick = lambda h: e.run("check", "--only-if-due", "--name-match", "skip", "--quiet", extra={"SEQNIX_TEST_NOW": stamp(h / 24)})
    attempt = lambda: e.status()["last_attempt"]
    tick(0)
    assert e.status().get("incomplete_runs") == 1 and not e.status().get("last_success")
    for h, runs in ((1.5, False), (2.5, True), (5.5, False), (6.7, True), (14.5, False), (14.8, True)):
        before = attempt()
        tick(h)
        assert (attempt() != before) == runs, (h, runs, before, attempt(), e.status().get("incomplete_runs"))
    assert e.status()["incomplete_runs"] == 4
    # KEV is back: the next due check is full and the count starts again.
    e.write()
    tick(31)
    assert e.status().get("last_success") and "incomplete_runs" not in e.status(), e.status().get("incomplete_runs")


# `namematch::REDUCTION`: a copy of another reduction is downloaded again
# as a first download is. A bump there fails t_catching_up_is_retried_at_
# the_usual_pace until it is made here too (the scenarios run without the
# sources in the Nix build).
NVD_REDUCTION = 2


def t_catching_up_is_retried_at_the_usual_pace(e):
    # The name match is a week old and its scan fails (no NVD here): the
    # check is not full, but no source failed. It is catching up, and keeps
    # the usual 2 hours.
    name_match_world(e, [("namematch.json", 7, NM_HIT)])
    tick = lambda h: e.run("check", "--only-if-due", "--name-match", "auto", "--quiet", extra={"SEQNIX_TEST_NOW": stamp(h / 24)})
    tick(0)
    st = e.status()
    assert not st.get("last_success") and "incomplete_runs" not in st, (st.get("last_success"), st.get("incomplete_runs"))
    for h in (2.5, 5.0, 7.5):
        before = e.status()["last_attempt"]
        tick(h)
        assert e.status()["last_attempt"] != before, h
    # With a whole NVD copy at hand the scan is no first download: it keeps
    # failing (the NVD down, a package without a derivation file here), and
    # every tick asked the tracker, KEV and EPSS again.
    os.makedirs(os.path.join(e.root, "cache", "nvd"), exist_ok=True)
    with open(os.path.join(e.root, "cache", "nvd", "state.json"), "w") as fh:
        json.dump({"full_at": stamp(-10), "reduction": NVD_REDUCTION}, fh)
    tick(10)
    assert e.status().get("incomplete_runs") == 1, e.status().get("incomplete_runs")
    for h, runs in ((11.5, False), (12.5, True), (15.5, False), (16.6, True)):
        before = e.status()["last_attempt"]
        tick(h)
        assert (e.status()["last_attempt"] != before) == runs, (h, runs, e.status().get("incomplete_runs"))


def t_malformed_feed_is_contained(e):
    e.check()
    e.issues[0]["github_issue"] = "x"
    e.issues[1]["suggestions"][0]["metrics"] = {"a": 1}
    e.write()
    r = e.check()
    assert r.returncode == 0, "a feed that changed shape is that source's failure, not a crash"
    assert e.status()["sources"]["nixpkgs tracker"]["ok"] is False
    assert e.find("foo")["state"] == "open"


def t_broken_issue_cache_closes_nothing(e):
    e.check()
    with open(os.path.join(e.state, "issues.json"), "w") as f:
        f.write('{"issues": {')
    with open(os.path.join(e.fx, "tracker.json"), "w") as f:
        f.write("garbage")
    e.clear_calls()
    e.check()
    assert e.find("foo")["state"] == "open" and e.calls() == []


def t_hostile_text_stays_text(e):
    evil = "\x1b[31mRED‮</script><img src=x onerror=alert(1)>`rm -rf`\nNEXT"
    e.issues[0]["title"] = evil
    e.issues[0]["suggestions"][0]["title"] = evil
    e.write()
    e.check()
    outs = [e.run(*a).stdout for a in (["status"], ["list", "--all"], ["show", e.find("foo")["id"]], ["export", "--all", "--with-text"])]
    for out in outs + e.calls():
        assert "\x1b" not in out and "‮" not in out, "control and bidi characters must not reach a terminal or a clipboard"
    plain = e.run("export", "--all").stdout
    assert "RED" not in plain, "feed text stays out of the default export"
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as f:
        html = f.read()
    assert '<html lang="en">' in html
    assert html.count("</script>") == 2, "feed text must not be able to end a script element"
    data = re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1)
    assert "<" not in data and ">" not in data, "the data block must not be able to close its element"
    style = re.search(r"<style>(.*?)</style>", html, re.S).group(1)
    script = re.search(r"<script>(.*?)</script>\n</body>", html, re.S).group(1)
    for block in (style, script):
        digest = base64.b64encode(hashlib.sha256(block.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in html, "the CSP must allow exactly the inline blocks that are there"



NM_KEY = "V:CVE-2026-0005:bar"
NM_ROW = "name match (NVD)"
NM_HIT = [{"pname": "bar", "version": "1.0", "cves": ["CVE-2026-0005"]}]


def name_match_world(e, files, rows=None):
    """KEV names CVE-2026-0005 for the product Bar, and the name-match
    results in the state directory are `files`: (name, days ago, hits)."""
    e.kev.append(kev_entry("CVE-2026-0005", "Example", "Bar", "Example Bar Vulnerability"))
    e.write()
    os.makedirs(e.state, exist_ok=True)
    put_name_match(e, files)
    if rows is not None:
        with open(os.path.join(e.state, "status.json"), "w") as fh:
            json.dump({"installed_at": stamp(-30), "sources": rows}, fh)


def put_name_match(e, files):
    for name, ago, hits in files:
        with open(os.path.join(e.state, name), "w") as fh:
            json.dump({"ran": stamp(-ago), "system": "/nix/store/x-system", "hits": hits}, fh)


def nm_finding(e):
    hits = [f for f in e.findings() if f["key"] == NM_KEY]
    assert hits, f"no name-match finding for bar: {[f['key'] for f in e.findings()]}"
    return hits[0]


def packages(**changes):
    """A channel's packages.json: the usual index with some entries replaced (None removes one)."""
    pk = {a: {"name": n} for a, n in INDEX.items()}
    for attr, entry in changes.items():
        if entry is None:
            pk.pop(attr, None)
        else:
            pk[attr] = entry if isinstance(entry, dict) else {"name": entry}
    return {"version": 2, "packages": pk}


def new_release(e, channel, name):
    """The channel published a new release, and the channel was last asked long enough ago to be asked again."""
    with open(os.path.join(e.fx, f"pkg-{channel}.release"), "w") as f:
        f.write(name)
    path = os.path.join(e.root, "cache", "pkgindex.json")
    with open(path, encoding="utf-8") as f:
        index = json.load(f)
    for entry in index.values():
        if isinstance(entry, dict):
            entry["checked"] = stamp(-30)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(index, f)


def write_lock(e, nodes, inputs=None, **top):
    """A flake.lock. Its root names every node as an input of the same name, unless inputs says otherwise."""
    path = os.path.join(e.root, "flake.lock")
    if isinstance(nodes, dict):
        nodes = dict(nodes, root={"inputs": {k: k for k in nodes} if inputs is None else inputs})
    with open(path, "w", encoding="utf-8") as f:
        json.dump(dict({"nodes": nodes, "root": "root", "version": 7}, **top), f)
    return path


# A system version that autodetection could turn into a channel that exists in
# the fixtures. With it set, "the entry was dropped and another channel was
# checked instead" would go through unnoticed, which is what must not happen.
DETECTABLE = {"SEQNIX_TEST_NIXOS_VERSION": "26.11.20261101.abcdef0"}


def t_config_drives_hints_and_channels(e):
    e.put("pkg-nixos-unstable.json", packages(foo="foo-1.3.0"))
    e.put("config.json", {"channels": {"main": "nixos-26.05", "edge": "nixos-unstable"},
                          "hints": {"update": "UPDATE-HINT", "kernel": "KERNEL-HINT", "urgent": "URGENT-HINT"}})
    e.check()
    e.check(kernel="6.18.30")
    out = e.run("show", e.find("foo")["id"]).stdout
    assert "UPDATE-HINT" in out, out
    assert "In the latest main release: foo 1.2.1" in out, out
    assert "In the latest edge release: foo 1.3.0" in out, out
    assert "KERNEL-HINT" in e.run("show", e.find("linux")["id"]).stdout
    assert "URGENT-HINT" in e.run("brief").stdout
    detail = e.status()["sources"]["channel index"]["detail"]
    assert "main: nixos-26.05-fixture" in detail and "edge: nixos-unstable-fixture" in detail, detail


def t_channel_change_under_the_same_label_is_fetched_again(e):
    e.check()
    e.put("pkg-nixos-26.11.json", packages(foo="foo-9.9.9"))
    e.put("config.json", {"channels": {"stable": "nixos-26.11"}})
    e.check()
    st = e.status()
    assert "nixos-26.11-fixture" in st["sources"]["channel index"]["detail"], st["sources"]["channel index"]
    assert "foo 9.9.9" in e.run("show", e.find("foo")["id"]).stdout, "the answer must come from the channel that is configured now"
    e.put("config.json", {"channels": {"stable": "nixos-99.99"}})
    e.check()
    st = e.status()
    assert st["sources"]["channel index"]["ok"] is False and "nixos-99.99" in st["sources"]["channel index"]["error"]
    assert st["sources"]["name check"]["ok"] is False, "the copy of another channel is no copy of this one"


def t_settings_entry_that_is_not_understood_is_an_error(e):
    e.put("pkg-nixos-26.11.json", packages())
    cases = [
        {"channels": {"Stable": "nixos-26.05"}}, {"channels": ["nixos-26.05"]}, {"channels": {"stable": None}},
        {"channels": {"stable": "NixOS-26.05"}}, {"channels": {"schema": "nixos-26.05"}},
        {"channels": {"stable\n": "nixos-26.05"}}, {"channels": {"stable": "nixos-26.05\n"}},
        {"channels": {"stable": "nixos-26.05"}, "hints": {"update": None}},
        {"channels": {"stable": "nixos-26.05"}, "hints": {"udpate": "x"}},
        {"channels": {"stable": "nixos-26.05"}, "hints": {"update": 5}},
        {"chanels": {"stable": "nixos-26.05"}}, {"channels": {"stable": "nixos-26.05"}, "lock_file": 5},
        {"channels": {"stable": "nixos-26.05"}, "lock_inputs": {"stable": "a b"}}, [], None,
        {"channels": {"stable": "nixos-26.05"}, "classifier": {"provider": "nosuch"}},
        {"channels": {"stable": "nixos-26.05"}, "classifier": {"provider": "jev", "threshold": 1.5}},
        {"channels": {"stable": "nixos-26.05"}, "classifier": {"provider": "jev", "url": "https://example.org/"}},
        {"channels": {"stable": "nixos-26.05"}, "classifier": "jev"},
        "{broken", "", "[" * 100000,
    ]
    for case in cases:
        if isinstance(case, str):
            with open(os.path.join(e.fx, "config.json"), "w") as f:
                f.write(case)
        else:
            e.put("config.json", case)
        r = e.check(extra=DETECTABLE)
        st = e.status()
        what = repr(case)[:60]
        assert r.returncode == 0, f"{what}: broken settings are not a crash: {r.stderr[-300:]}"
        assert st["sources"].get("settings", {}).get("ok") is False, f"{what}: accepted without a word"
        assert not st.get("last_success"), f"{what}: counted as a full check"
        assert "system" not in (st.get("pins") or {}), f"{what}: another channel was checked instead"
    with open(os.path.join(e.fx, "config.json"), "w") as f:
        json.dump({"channels": {"stable": "nixos-26.05"}, "hints": {"update": None}}, f)
    for cmd in (["show", "1"], ["brief"], ["status"]):
        out = e.run(*cmd).stdout
        assert "None" not in out and "settings file config.json" in out, (cmd, out)


def t_settings_error_does_not_name_the_home_directory(e):
    for target in ("missing.json", "."):
        r = e.check(extra={"SEQNIX_CONFIG": os.path.join(e.root, "home-of-alice", target)})
        assert r.returncode == 0
        with open(os.path.join(e.state, "status.json"), encoding="utf-8") as f:
            texts = [f.read(), e.run("export", "--all").stdout, e.run("status").stdout]
        assert "settings" in e.status()["sources"]
        for text in texts:
            assert "home-of-alice" not in text and e.root not in text, "this text is meant to be shared"


def t_broken_settings_do_not_hold_back_what_was_found(e):
    e.check(extra={"NOTIFY_RC": "1"})
    before = e.status()["last_success"]
    e.clear_calls()
    with open(os.path.join(e.fx, "config.json"), "w") as f:
        f.write("{broken")
    r = e.check()
    assert r.returncode == 0, r.stderr
    assert e.status()["sources"]["name check"]["ok"] is True, "the copy of the index from the good run is still used"
    assert e.status()["last_success"] == before, "a run with broken settings is not a full check"
    assert len(e.calls()) == 1 and "foo 1.2.0" in e.calls()[0], "a finding already made must still be delivered"
    assert e.status()["sources"]["settings"]["ok"] is False
    assert "WARNING" in e.run("status").stdout
    # The report links the row to the settings page, written next to it by
    # the check (a fresh one, private like the report).
    page = os.path.join(e.state, "settings.html")

    def report():
        with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
            return json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', fh.read(), re.S).group(1))
    d = report()
    row = next(s for s in d["sources"] if s["name"] == "settings")
    assert d["settings_page"] is True and row["fix_in_settings"] is True, (d["settings_page"], row)
    assert not any(s["fix_in_settings"] for s in d["sources"] if s["name"] != "settings"), d["sources"]
    assert os.path.exists(page) and oct(os.stat(page).st_mode & 0o777) == "0o600", "the link has a page, only its owner reads it"
    os.unlink(page)
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}})
    e.check()
    assert "settings" not in e.status()["sources"], "the row is there only while something is wrong"
    assert report()["settings_page"] is False and not os.path.exists(page), "nothing to fix: no link and no page written"
    # An error that names the settings in the tool's own words links too.
    e.put("config.json", {"lock_file": os.path.join(e.root, "none.lock"), "lock_inputs": {"stable": "nixpkgs"}})
    e.check()
    d = report()
    assert d["settings_page"] is True and [s["name"] for s in d["sources"] if s["fix_in_settings"]] == ["channel index"], d["sources"]


def t_one_bad_channel_does_not_cost_the_others(e):
    """A channel of the settings that does not exist costs that channel
    only, but the run is no full check (the owner's choice)
    and says so at the top of the status, the brief and the report, also
    while the last full check is recent."""
    e.check()
    full = e.status()["last_success"]
    assert full, "the starting point: a full check"
    e.put("config.json", {"channels": {"aaa": "nixos-typo", "stable": "nixos-26.05"}})
    e.check()
    st = e.status()
    assert st["sources"]["channel index"]["ok"] is False and "aaa" in st["sources"]["channel index"]["error"]
    assert st["last_success"] == full and st["sources_failed"] is True, "a channel that does not exist is no full check"
    warning = "WARNING: at the last check, channel index could not be read: aaa: there is no channel nixos-typo: check its name in the settings. No check is full"
    assert warning in e.run("status").stdout, e.run("status").stdout
    assert warning in e.run("brief").stdout, e.run("brief").stdout
    e.run("html")
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', fh.read(), re.S).group(1))
    row = next(s for s in data["sources"] if s["name"] == "channel index")
    assert row["fix_in_settings"] is True and row["needed"] is True, row
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}})
    e.check()
    assert e.status()["sources_failed"] is False and e.status()["sources"]["channel index"]["ok"] is True, "fixed: full again"
    assert "could not be read" not in e.run("status").stdout, "the warning goes with the fault"
    assert st["sources"]["name check"]["ok"] is True, "the channel that could be read is used"
    assert "stable" in e.find("foo")["fix"]
    with open(os.path.join(e.root, "cache", "pkgindex.json"), encoding="utf-8") as f:
        assert "stable" in json.load(f), "what was fetched is kept, not fetched again on every run"


def t_lock_file_of_any_shape_costs_only_the_pin_age(e):
    shapes = [
        {"nixpkgs": {"original": "x"}}, {"nixpkgs": {"locked": [1]}},
        {"nixpkgs": {"locked": {"lastModified": 10 ** 20}}}, [],
        {"nixpkgs": {"original": {"ref": "master"}, "locked": {"rev": "\x1b[31m", "lastModified": True}}},
    ]
    for nodes in shapes:
        e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "lock_file": write_lock(e, nodes),
                              "lock_inputs": {"stable": "nixpkgs", "dev": "nixpkgs"}})
        r = e.check()
        st = e.status()
        assert r.returncode == 0 and "internal error" not in st["sources"], f"{nodes!r}: {st['sources'].get('internal error')}"
        assert st["sources"]["channel index"]["ok"] is True, f"{nodes!r}: {st['sources']['channel index']}"
        if nodes == []:
            assert "lock file could not be read" in st["sources"]["channel index"]["detail"], "what it cost is said"
    pins = e.status()["pins"]
    assert pins["dev"]["channel"] is None, "a branch name in a lock file is not a channel to download"
    assert pins["dev"]["rev"] == "" and pins["dev"]["date"] is None


def t_lock_file_that_names_the_channels_must_be_readable(e):
    lock = write_lock(e, {"nixpkgs": {"original": {"ref": "nixos-26.05"},
                                      "locked": {"rev": "abcdef1234567890", "lastModified": 1760000000}}})
    e.put("config.json", {"lock_file": lock, "lock_inputs": {"stable": "nixpkgs"}})
    e.put("pkg-nixos-26.11.json", packages())
    e.check()
    pin = e.status()["pins"]["stable"]
    assert pin["channel"] == "nixos-26.05" and pin["rev"] == "abcdef123456" and pin["date"] == "2025-10-09", pin
    # Readable, but the channel is not in it: a branch, a renamed input, an empty file.
    for nodes in ({"nixpkgs": {"original": {"ref": "master"}}}, {"nixpkgs-renamed": {}}, {}, None):
        if nodes is None:
            os.unlink(lock)
        else:
            write_lock(e, nodes)
        e.check(extra=DETECTABLE)
        st = e.status()
        assert st["sources"]["channel index"]["ok"] is False and "lock file" in st["sources"]["channel index"]["error"], (nodes, st["sources"]["channel index"])
        assert "system" not in st["pins"], f"{nodes!r}: the lock file not naming a channel must not quietly switch to a guessed one"


def t_lock_input_is_the_flakes_own_input_not_a_node_name(e):
    """Nix numbers nodes of one name. Here "nixpkgs" belongs to a dependency and the system's is "nixpkgs_2"."""
    def node(ref, rev, when):
        return {"original": {"ref": ref}, "locked": {"rev": rev, "lastModified": when}}
    nodes = {"nixpkgs": node("nixos-25.11", "1111111111111111", 1700000000),
             "nixpkgs_2": node("nixos-26.05", "2222222222222222", 1760000000),
             "nixpkgs-unstable": node("nixos-unstable", "3333333333333333", 1770000000),
             "dep": {"inputs": {"nixpkgs": "nixpkgs", "other": ["nixpkgs-unstable"]}}}
    inputs = {"nixpkgs": "nixpkgs_2", "nixpkgs-unstable": "nixpkgs-unstable", "dep": "dep", "followed": ["dep", "other"]}
    e.put("pkg-nixos-unstable.json", packages())
    e.put("config.json", {"lock_file": write_lock(e, nodes, inputs),
                          "lock_inputs": {"stable": "nixpkgs", "edge": "followed", "gone": "nixpkgs_2"}})
    e.check()
    st = e.status()
    pin = st["pins"].get("stable") or {}
    assert pin.get("channel") == "nixos-26.05" and pin.get("rev") == "222222222222", f"the dependency's nixpkgs was read as the system's: {pin}"
    assert st["sources"]["channel index"]["ok"] is True, st["sources"]["channel index"]
    assert st["pins"]["edge"]["rev"] == "333333333333", "an input that follows another one is a path from the root"
    assert "gone" not in st["pins"] and "no input nixpkgs_2" in st["sources"]["channel index"]["detail"], "a node name is not an input name"
    nodes["dep"]["inputs"]["loop"] = ["nixpkgs"]
    # Every step of this one resolves, so only a budget stops it: 20 to the power of 8 steps otherwise.
    fan = {"a0": "dep", **{f"a{n}": [f"a{n - 1}"] * 20 for n in range(1, 9)}}
    nodes["dep"]["inputs"].update(fan)
    cases = [(i, {}) for i in ({"nixpkgs": ["nixpkgs"]}, {"nixpkgs": [["x"]]}, {"nixpkgs": 5}, {"nixpkgs": []}, [],
                               {"nixpkgs": ["dep", "loop"], "dep": "dep"}, dict(fan, nixpkgs=["a8"]))]
    cases += [({"nixpkgs": "nixpkgs_2"}, {"root": r}) for r in (None, 5, ["root"], "missing", "version")]
    for broken, top in cases:
        e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "lock_file": write_lock(e, nodes, broken, **top),
                              "lock_inputs": {"stable": "nixpkgs"}})
        r = e.check()  # the run is killed after two minutes, which fails the scenario
        st = e.status()
        what = str((broken, top))[:80]
        assert r.returncode == 0 and "internal error" not in st["sources"], f"{what}: {st['sources'].get('internal error')}"
        assert st["sources"]["channel index"]["ok"] is True and st["pins"]["stable"]["rev"] == "", (what, st["pins"])
        assert "no input nixpkgs" in st["sources"]["channel index"]["detail"], f"{what}: what it cost is said"


def t_channel_detection(e):
    e.put("config.json", {})
    e.put("pkg-nixos-unstable.json", packages())
    for text, want in (("26.05.1234.abcdef0", "nixos-26.05"), ("26.11pre1234.abcdef0", "nixos-unstable"),
                       ("26.05.20261101.abcdef0 (Yarara)", "nixos-26.05")):
        e.check(extra={"SEQNIX_TEST_NIXOS_VERSION": text})
        st = e.status()
        assert st["pins"]["system"]["channel"] == want, (text, st["pins"])
        assert st["sources"]["channel index"]["ok"] is True, (text, st["sources"]["channel index"])
    e.check(extra={"SEQNIX_TEST_NIXOS_VERSION": "mybox-12.34-custom"})
    assert "no channel to check" in e.status()["sources"]["channel index"]["error"], "digits in the middle of a label are not a release"
    e.check(extra={"SEQNIX_TEST_NIXOS_VERSION": "27.05.20261101.abcdef0"})
    err = e.status()["sources"]["channel index"]["error"]
    assert "nixos-27.05" in err and "guessed" in err and "in the settings" in err, err
    assert "could not be read" in e.run("status").stdout, "a channel that does not exist waits for the settings"
    # A guessed channel whose server is down is no reason to change the
    # settings: no warning that says so, the next check may be full.
    e.put("pkg-nixos-25.11.json", packages())
    with open(os.path.join(e.fx, "pkg-nixos-25.11.json.status"), "w") as f:
        f.write("503")
    e.check(extra={"SEQNIX_TEST_NIXOS_VERSION": "25.11.1234.abcdef0"})
    err = e.status()["sources"]["channel index"]["error"]
    assert "503" in err and "guessed" in err and "in the settings" not in err, err
    assert "could not be read" not in e.run("status").stdout, "a server that is down is not the settings' fault"


def t_closed_is_the_same_word_everywhere(e):
    e.check()
    e.inventory = [x for x in e.inventory if x != "foo-1.2.0"] + ["foo-1.2.1"]
    e.write()
    e.check()
    out = e.run("list", "--state", "closed").stdout
    assert "[closed]" in out and "foo" in out, out
    assert "State: closed" in e.run("show", e.find("foo")["id"]).stdout


def t_backdoor_is_critical_without_kev_only_when_confirmed(e):
    """The built-in words alone confirm nothing (the owner's rule:
    they miss real compromised releases and fire on ordinary
    sentences): without a classifier the finding is 'not confirmed' at
    high and still told. A confident yes of the classifier pages."""
    e.issues.append(issue(4, "CVE-2026-0004", "bar", ["==1.0"], "1.0", title="Malicious code was added to the bar release tarball (backdoor)"))
    e.issues[-1]["suggestions"][0]["description"] = "A backdoor in bar 1.0."
    e.write()
    e.check()
    hits = [f for f in e.findings() if f["pname"] == "bar" and f["type"].startswith("malicious")]
    assert hits and hits[0]["type"] == "malicious-unconfirmed" and hits[0]["level"] == "high", "the pattern alone is no confirmation"
    assert any("CVE-2026-0004 (possible malicious code)" in c for c in e.calls()), "not confirmed is still told"
    e.clear_calls()
    classifier(e, rules=[("bar release tarball", 0.97)])
    e.check()
    hits = [f for f in e.findings() if f["pname"] == "bar" and f["type"] == "malicious"]
    assert hits and hits[0]["level"] == "critical", "a compromised release must not wait for KEV"
    assert "What to do: this version carries malicious code" in e.run("show", hits[0]["id"]).stdout, "'wait for a fix' is the wrong advice here"
    assert any("CVE-2026-0004 (malicious code)" in c for c in e.calls()), "the tag is the tool's own, not a phrase from the feed"


def t_ordinary_wording_is_not_a_backdoor(e):
    e.issues[1]["suggestions"][0]["description"] = "A malicious server could execute malicious code on the client."
    e.write()
    e.check()
    assert e.find("bar")["level"] == "info"


TEST_KEY = "test-key-ZZKEY-0123456789"  # gitleaks:allow (made up for the fake service; the scenarios look for it in outputs)
XZ_WORDING = "Malicious code was discovered in the upstream tarballs of curl, starting with version 8.23.0."
ORDINARY_WORDING = "A flaw in bar allows a remote attacker to plant a backdoor on the host."
CANARY = ["examplelib 5.6.0", 0.97]


def classifier(e, rules=(), provider="jev", mode=0o600, canary=True, **fx):
    """Switch the wording classifier on, with a fake service that answers by these rules."""
    key = os.path.join(e.root, "classifier.key")
    with open(key, "w") as f:
        f.write(TEST_KEY + "\n")
    os.chmod(key, mode)
    e.put("config.json", {"channels": {"stable": "nixos-26.05"},
                          "classifier": dict({"provider": provider, "key_file": key}, **fx.pop("settings", {}))})
    e.put("classifier.json", dict({"rules": ([CANARY] if canary else []) + [list(r) for r in rules], "default": 0.02}, **fx))


def asked(e):
    path = os.path.join(e.fx, "classifier.log")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def wording_issues(e):
    """An ordinary record that the old pattern takes for a backdoor, and a real one that it misses."""
    e.issues[1]["suggestions"][0]["description"] = ORDINARY_WORDING
    e.issues.append(issue(5, "CVE-2026-0005", "curl", ["==8.23.0"], "8.23.0", title="curl: security incident"))
    e.issues[-1]["suggestions"][0]["description"] = XZ_WORDING
    e.write()


def t_classifier_decides_the_wording(e):
    wording_issues(e)
    e.check()
    bar = e.find("bar")
    assert bar["level"] == "high" and bar["type"] == "malicious-unconfirmed", "the starting point: the pattern alone takes an ordinary sentence for 'not confirmed'"
    e.clear_calls()
    classifier(e, rules=[("upstream tarballs of curl", 0.97), ("plant a backdoor on the host", 0.03)])
    r = e.check()
    assert r.returncode == 0, r.stderr
    st = e.status()
    assert st["sources"]["wording check"]["ok"] is True, st["sources"]["wording check"]
    assert e.find("bar")["level"] == "info", "a confident no takes the false alarm back"
    curl = e.find("curl")
    assert curl["type"] == "malicious" and curl["level"] == "critical", "a confident yes pages, whatever the pattern thought"
    assert any("CVE-2026-0005 (malicious code)" in c for c in e.calls())
    bodies = asked(e)
    assert bodies[0]["state"].startswith("Malicious code was found in the official release") and "questions" in bodies[0]
    e.check()
    assert len(asked(e)) == len(bodies), "a record is asked about once"


def t_classifier_requests_do_not_depend_on_what_is_installed(e):
    logs = []
    for env, extra in ((e, ["zzsecret-9.9.9"]), (Env(), [])):
        try:
            wording_issues(env)
            env.issues.append(issue(6, "CVE-2026-0006", "notinstalledpkg", ["<2"], "1.0", title="Backdoor in notinstalledpkg"))
            env.inventory = [x for x in env.inventory if not x.startswith("curl-")] + extra if extra else env.inventory
            env.write()
            classifier(env)
            env.check()
            with open(os.path.join(env.fx, "classifier.log"), encoding="utf-8") as f:
                logs.append(f.read())
        finally:
            if env is not e:
                env.close()
    assert logs[0] == logs[1] and logs[0], "two machines with different packages send exactly the same requests"
    assert "notinstalledpkg" in logs[0], "records about packages that are not installed are asked about too"
    for marker in ("zzsecret", "1.2.0", "10.6p1", "/nix/store", TEST_KEY):
        assert marker not in logs[0], marker


def t_classifier_down_never_means_clean(e):
    wording_issues(e)
    classifier(e, rules=[("upstream tarballs of curl", 0.97), ("plant a backdoor on the host", 0.5)])
    e.check()
    assert e.find("bar")["type"] == "malicious-unconfirmed" and e.find("bar")["level"] == "high", "an unsure answer is neither a page at critical nor a dismissal"
    e.issues.append(issue(7, "CVE-2026-0007", "bash", ["==5.3"], "5.3", title="A backdoor in the bash 5.3 release tarball"))
    e.write()
    os.unlink(os.path.join(e.fx, "classifier.json"))
    r = e.check()
    st = e.status()
    assert r.returncode == 0 and st["sources"]["wording check"]["ok"] is False
    assert "could not be reached" in st["sources"]["wording check"]["error"]
    assert st.get("last_success"), "an optional extra that is down does not make the check incomplete"
    assert e.find("curl")["level"] == "critical", "an answer already given stays in force"
    bash = e.find("bash")
    assert bash["type"] == "malicious-unconfirmed" and bash["level"] == "high", "not asked is 'not confirmed', never 'not malicious' and never critical"


def wording_file(e, change=None):
    path = os.path.join(e.state, "wording.json")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if change:
        change(data)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
    return data


def digest(title, desc):
    return hashlib.sha256(f"{title} {desc}".encode()).hexdigest()[:24]


def t_classifier_answer_that_cannot_be_trusted_is_not_kept(e):
    wording_issues(e)
    curl = "upstream tarballs of curl"
    cases = [
        # the service as a whole: the control texts are answered right, or would be, and it still must not be believed
        {"status": 401}, {"status": 302}, {"status": 529}, {"default": "ZZBODY not json"}, {"default": "{}"},
        # the same number to everything: caught by the control texts
        {"canary": False, "default": 0.5}, {"canary": False, "default": 0.0}, {"canary": False, "default": 0.99},
        # the control texts pass, one record's answer is not a probability
        {"rules": [(curl, "{\"answers\": {\"q\": {\"noul\": NaN}}}")]}, {"rules": [(curl, "{\"answers\": {\"q\": {\"noul\": 1.5}}}")]},
        {"rules": [(curl, "{\"answers\": {\"q\": {\"noul\": \"0.99\"}}}")]}, {"rules": [(curl, "{\"answers\": {\"q\": {\"noul\": true}}}")]},
        {"rules": [(curl, "ZZBODY {\"answers\": 1}")]}, {"rules": [(curl, "{\"answers\": {\"q\": {\"noul\": 0.99}}} " + "x" * 70000)]},
    ]
    for fx in cases:
        classifier(e, **fx)
        r = e.check()
        st = e.status()
        assert r.returncode == 0 and "internal error" not in st["sources"], (fx, st["sources"].get("internal error"))
        assert st["sources"]["wording check"]["ok"] is False, f"{str(fx)[:80]}: believed"
        kept = wording_file(e)["answers"]
        assert digest("curl: security incident", XZ_WORDING) not in kept, f"{str(fx)[:80]}: kept"
        assert e.find("curl")["type"] != "malicious", f"{str(fx)[:80]}: paged on an answer that is not a probability"
        assert e.find("bar")["level"] in ("high", "info"), "the pattern's hit reads 'not confirmed', or 'no' once that was really answered"
    texts = [e.run(*a).stdout for a in (["status"], ["export", "--all"], ["brief"])]
    for name in os.listdir(e.state):
        with open(os.path.join(e.state, name), encoding="utf-8", errors="replace") as f:
            texts.append(f.read())
    for text in texts:
        assert TEST_KEY not in text and "ZZBODY" not in text, "neither the key nor a piece of a response is ever written down"


def t_classifier_answer_belongs_to_one_text(e):
    wording_issues(e)
    classifier(e, rules=[("plant a backdoor on the host", 0.03)])
    e.check()
    assert e.find("bar")["level"] == "info"
    # The record is rewritten into a real one, and the service will not judge the new text.
    e.issues[1]["suggestions"][0]["description"] = "Malicious code was added to the bar release tarball, a backdoor in bar 1.0."
    e.write()
    classifier(e, rules=[("bar release tarball", "refuse")])
    e.check()
    bar = e.find("bar")
    assert bar["level"] == "high" and bar["type"] == "malicious-unconfirmed", "a 'no' given to the earlier text says nothing about this one"
    # The same CVE in a second issue with a harmless text: its 'no' must not cover the first.
    e.issues.append(issue(8, "CVE-2026-0002", "notinstalledpkg", ["<2"], "1.0", title="A compromised server can crash notinstalledpkg"))
    e.write()
    e.check()
    assert e.find("bar")["level"] == "high"


def t_classifier_key_file_must_be_private(e):
    wording_issues(e)
    classifier(e, mode=0o644)
    e.check()
    err = e.status()["sources"]["wording check"]
    assert err["ok"] is False and "chmod 600" in err["error"], err
    assert asked(e) == [], "nothing is sent with a key that others can read"
    for content in ("two words", "line-one-0123456789\nX-Injected: 1", "", "\u03ba\u03bb\u03b5\u03b9\u03b4\u03af-0123456789"):
        classifier(e)
        with open(os.path.join(e.root, "classifier.key"), "w", encoding="utf-8") as f:
            f.write(content)
        e.check()
        err = e.status()["sources"]["wording check"]
        assert err["ok"] is False and "does not hold a key" in err["error"], (content, err)
        assert asked(e) == []
    classifier(e, settings={"threshold": 0.98})
    e.check()
    assert e.status()["sources"]["wording check"]["ok"] is True, "the control text has its own bound, not the owner's threshold"


def t_classifier_one_refused_record_does_not_block_the_rest(e):
    wording_issues(e)
    classifier(e, rules=[("plant a backdoor on the host", "refuse"), ("upstream tarballs of curl", 0.97)],
               settings={"threshold": 0.95})
    e.check()
    assert e.status()["sources"]["wording check"]["ok"] is True
    assert e.find("curl")["level"] == "critical"
    assert e.find("bar")["level"] == "high", "refused is 'not confirmed'"
    n = len(asked(e))
    e.check()
    assert len(asked(e)) == n, "and it is not asked again every day"
    classifier(e, rules=[("upstream tarballs of curl", 0.97)], settings={"threshold": 0.98})
    e.check()
    assert e.find("curl")["level"] == "high", "the threshold is applied to the stored number, when matching"


def t_classifier_step_is_bounded(e):
    wording_issues(e)
    classifier(e, settings={"max_per_run": 1})
    e.check()
    row = e.status()["sources"]["wording check"]
    assert row["ok"] is True and "left for the next run: 1" in row["detail"], row
    assert len(asked(e)) == 3, "two control texts and one record"
    e.check()
    row = e.status()["sources"]["wording check"]
    assert len(asked(e)) == 6 and "left for the next run" not in row["detail"], "the rest follows on the next run"


def t_classifier_file_edited_by_hand(e):
    wording_issues(e)
    rules = [("upstream tarballs of curl", 0.97), ("plant a backdoor on the host", 0.03)]
    classifier(e, rules=rules)
    e.check()
    not_wide = digest("Example issue", "")
    for value in (5.0, -3.0, "0.99", True, None, 1):
        def poke(data):
            for a in data["answers"].values():
                a["p"] = value
            data["answers"][not_wide] = {"p": 0.99, "tag": "jev/jev-latest/1"}
        wording_file(e, poke)
        os.rename(os.path.join(e.fx, "classifier.json"), os.path.join(e.fx, "classifier.off"))
        e.check()
        os.rename(os.path.join(e.fx, "classifier.off"), os.path.join(e.fx, "classifier.json"))
        assert e.status()["sources"]["wording check"]["ok"] is False, f"{value!r}: such an entry has to be asked about again"
        assert e.find("curl")["type"] != "malicious", f"{value!r} is not a probability"
        assert e.find("bar")["level"] == "high", f"{value!r} is not a 'no' either: the pattern's hit is 'not confirmed'"
        assert e.find("foo")["type"] == "exploited", "an answer cannot raise a text the wide filter does not pick"
        e.check()
        assert e.find("curl")["type"] == "malicious" and e.find("bar")["level"] == "info", f"{value!r}: replaced by a real answer once the service is back"
    for broken in ([], "x", None):
        wording_file(e, lambda data: data.update(answers=broken))
        e.check()
        assert e.status()["sources"]["wording check"]["ok"] is True, f"answers = {broken!r} must heal"
        assert e.find("curl")["type"] == "malicious"


def t_broken_settings_do_not_switch_the_classifier_off(e):
    wording_issues(e)
    classifier(e, rules=[("upstream tarballs of curl", 0.97), ("plant a backdoor on the host", 0.03)])
    e.check()
    e.clear_calls()
    n = len(asked(e))
    with open(os.path.join(e.fx, "config.json"), "w") as f:
        f.write("{broken")
    e.check()
    assert e.find("curl")["level"] == "critical", "the answers already given go on being used"
    assert e.find("bar")["level"] == "info", "and the pattern alone does not come back to page for an ordinary sentence"
    assert e.calls() == [] and len(asked(e)) == n, "nothing is asked while the settings cannot be read"
    row = e.status()["sources"]["wording check"]
    assert row["ok"] is False and "settings cannot be read" in row["error"], "the row must not go on saying 'asked today'"
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}})
    e.check()
    assert e.find("bar")["level"] == "high" and e.find("bar")["type"] == "malicious-unconfirmed" and "wording check" not in e.status()["sources"], "switched off on purpose is off: the pattern alone, not confirmed"
    assert wording_file(e)["on"] is False
    with open(os.path.join(e.fx, "config.json"), "w") as f:
        f.write("{broken")
    e.check()
    assert e.find("bar")["level"] == "high" and "wording check" not in e.status()["sources"], "and stays off when the settings break later"
    # On again, then both the settings and the stored answers become unreadable.
    classifier(e, rules=[("upstream tarballs of curl", 0.97), ("plant a backdoor on the host", 0.03)])
    e.check()
    assert e.find("bar")["level"] == "info"
    for name, where in (("config.json", e.fx), ("wording.json", e.state)):
        with open(os.path.join(where, name), "w") as f:
            f.write("{broken")
    e.check()
    assert e.find("bar")["level"] == "high", "answers lost as well: the pattern hit is not confirmed, not a page at critical"


def t_unsure_wording_does_not_rename_an_exploited_finding(e):
    e.issues[2]["suggestions"][0]["description"] = "A backdoor account can be created through this flaw."
    # A second CVE of the same issue that sorts first, is not in KEV and is unsure as well.
    e.issues[2]["suggestions"].insert(0, dict(e.issues[2]["suggestions"][0], cve_id="CVE-2025-0009", title="Another backdoor account"))
    e.kev.append(kev_entry("CVE-2026-0003", "OpenBSD", "OpenSSH", "OpenSSH Example", added=0))
    e.write()
    classifier(e, rules=[("backdoor account", 0.5)])
    e.check()
    ssh = e.find("openssh")
    assert ssh["level"] == "high" and ssh["type"] == "exploited-unconfirmed", ssh["type"]
    assert any("(KEV)" in c and "openssh" in c for c in e.calls())


def t_classifier_that_refuses_everything_parks_nothing(e):
    for n in range(10, 18):
        e.issues.append(issue(n, f"CVE-2026-00{n}", "notinstalledpkg", ["<2"], "1.0", title=f"Backdoor number {n} in notinstalledpkg"))
    e.write()
    classifier(e, rules=[("in notinstalledpkg", "refuse")])
    e.check()
    row = e.status()["sources"]["wording check"]
    assert row["ok"] is False and "refuses too many" in row["error"], row
    assert not [a for a in wording_file(e)["answers"].values() if "refused" in a], "a service that refuses everything is the service's fault"
    # Refusing many while answering others is those texts' fault: they are parked and the rest is judged.
    wording_issues(e)
    classifier(e, rules=[("in notinstalledpkg", "refuse"), ("upstream tarballs of curl", 0.97)])
    n = len(asked(e))
    e.check()
    row = e.status()["sources"]["wording check"]
    assert row["ok"] is True and "texts judged: 2," in row["detail"], row
    assert e.find("curl")["level"] == "critical", "the texts behind the refused ones are reached"
    assert len(asked(e)) - n == 12, "two control texts, eight refused, two answered"
    e.check()
    assert len(asked(e)) - n == 12, "a refused text waits some days before it is tried again"
    wording_file(e, lambda data: [a.update(refused=stamp(-30)) for a in data["answers"].values() if "refused" in a])
    classifier(e)
    e.check()
    assert len(asked(e)) - n == 22 and "texts judged: 10," in e.status()["sources"]["wording check"]["detail"], "and then it is"


def t_classifier_answers_survive_a_tracker_copy_that_is_not_whole(e):
    wording_issues(e)
    classifier(e, rules=[("upstream tarballs of curl", 0.97)])
    e.check()
    assert len(wording_file(e)["answers"]) == 2
    with open(os.path.join(e.state, "issues.json"), "w") as f:
        f.write('{"issues": {')
    with open(os.path.join(e.fx, "tracker.json"), "w") as f:
        f.write("garbage")
    e.check()
    assert len(wording_file(e)["answers"]) == 2, "no tracker copy is not 'these texts are gone'"
    e.issues = e.issues[:1]
    e.write()
    e.check()
    assert len(wording_file(e)["answers"]) == 0, "texts that really left the copy are dropped"


def t_other_classifier_providers(e):
    wording_issues(e)
    for settings, fx, field in (
        ({"provider": "gemini"}, {}, "input"),
        ({"provider": "microsoft", "url": "https://example.services.ai.azure.com/providers/microsoft/v1/systemone", "model": "my-decision"}, {}, "state"),
        ({"provider": "cloudflare", "url": "https://api.cloudflare.com/client/v4/accounts/" + "0a" * 16 + "/ai/run/@cf/cloudflare/clef-flash"},
         {"wrapped": True}, "state"),
        ({"provider": "local", "url": "http://127.0.0.1:8080/v1/systemone", "key_file": ""}, {}, "state"),
    ):
        classifier(e, rules=[("upstream tarballs of curl", 0.97)], settings=settings, **fx)
        open(os.path.join(e.fx, "classifier.log"), "w").close()
        e.check()
        row = e.status()["sources"]["wording check"]
        assert row["ok"] is True, (settings["provider"], row)
        assert e.find("curl")["type"] == "malicious", settings["provider"]
        body = asked(e)[0]
        assert field in body and body["model"] == settings.get("model", {"gemini": "gemini-decision-1"}.get(settings["provider"], "clef-flash"))
    cf = "https://api.cloudflare.com/client/v4/accounts/" + "0a" * 16 + "/ai/run/@cf/"
    for bad in ({"provider": "local", "url": "http://example.org:8080/v1/systemone", "key_file": ""},
                {"provider": "local", "url": "http://127.0.0.1:8080/x?key=1", "key_file": ""},
                {"provider": "local", "url": "http://127.0.0.1:99999/v1/systemone", "key_file": ""},
                {"provider": "local", "url": "http://127.0.0.1:0/v1/systemone", "key_file": ""},
                {"provider": "local", "url": "http://user@127.0.0.1:8080/v1/systemone", "key_file": ""},
                {"provider": "local", "url": "http://127.0.0.1:8080/v1/systemone\n", "key_file": ""},
                {"provider": "microsoft", "url": "http://example.org/x", "model": "m"}, {"provider": "microsoft", "url": "https://example.org/x"},
                {"provider": "microsoft", "url": "https://example.org/a/../b", "model": "m"},
                {"provider": "cloudflare", "url": "https://example.org/client/v4/accounts/" + "0a" * 16 + "/ai/run/@cf/x"},
                {"provider": "cloudflare", "url": cf + "../../../x"}, {"provider": "cloudflare", "url": cf + "a//b"},
                {"provider": "gemini", "url": "https://example.org/x"}, {"provider": "gemini", "key_file": "relative/key"}):
        e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "classifier": dict({"key_file": "~/k"}, **bad)})
        e.check()
        assert e.status()["sources"].get("settings", {}).get("ok") is False, f"{bad}: accepted"


def t_local_classifier_over_real_http(e):
    """The one scenario where the request really goes out, to a server of this test on loopback."""
    import http.server
    import threading

    seen = {"headers": [], "elsewhere": 0, "mode": "ok"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen["elsewhere"] += 1
            self.send_response(200)
            self.end_headers()

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/v1/systemone":
                seen["elsewhere"] += 1
            seen["headers"].append({k.lower(): v for k, v in self.headers.items()})
            if seen["mode"] == "redirect":
                self.send_response(307)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/elsewhere")
                self.end_headers()
                return
            text = body["state"]
            p = 0.97 if "examplelib 5.6.0" in text or "upstream tarballs of curl" in text else 0.03
            out = b"ZZBODY garbage" if seen["mode"] == "garbage" else json.dumps({"answers": {"q": {"type": "noul", "noul": p}}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        wording_issues(e)
        url = f"http://127.0.0.1:{server.server_port}/v1/systemone"
        e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "classifier": {"provider": "local", "url": url}})
        # A proxy in the environment must not get the texts: "local" means nothing leaves the machine.
        extra = {"SEQNIX_TEST_LOCAL_HTTP": "1", "http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"}
        for mode in ("redirect", "garbage"):
            seen["mode"] = mode
            e.check(extra=extra)
            row = e.status()["sources"]["wording check"]
            assert row["ok"] is False and "ZZBODY" not in json.dumps(row), (mode, row)
            assert seen["elsewhere"] == 0, "a redirect is not followed"
            assert not wording_file(e)["answers"]
        seen["mode"] = "ok"
        e.check(extra=extra)
        row = e.status()["sources"]["wording check"]
        assert row["ok"] is True, row
        assert e.find("curl")["type"] == "malicious" and e.find("bar")["level"] == "info"
        for h in seen["headers"]:
            assert "authorization" not in h and "api-key" not in h and "x-goog-api-key" not in h, "a model on this machine gets no key"
            assert h["user-agent"] == "seqnix/1" and h["content-type"] == "application/json"
        # A local server that asks for a key gets it as a bearer token, and only it.
        key = os.path.join(e.root, "classifier.key")
        with open(key, "w") as f:
            f.write(TEST_KEY + "\n")
        os.chmod(key, 0o600)
        e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "classifier": {"provider": "local", "url": url, "key_file": key}})
        os.remove(os.path.join(e.state, "wording.json"))
        seen["headers"].clear()
        e.check(extra=extra)
        assert e.status()["sources"]["wording check"]["ok"] is True, e.status()["sources"]["wording check"]
        assert seen["headers"], "the texts were asked again"
        for h in seen["headers"]:
            assert h.get("authorization") == "Bearer " + TEST_KEY, h
            assert "api-key" not in h and "x-goog-api-key" not in h
    finally:
        server.shutdown()
        server.server_close()


def t_insecure_mark_needs_the_exact_version(e):
    e.put("pkg-nixos-26.05.json", {"version": 2, "packages": dict(
        {a: {"name": n} for a, n in INDEX.items()},
        bar={"name": "bar-1.0", "meta": {"insecure": True}},
        openssl_1_1={"name": "openssl-1.1.1w", "meta": {"insecure": True}},
    )})
    e.check()
    marks = [f for f in e.findings() if f["type"] == "insecure"]
    assert [f["pname"] for f in marks] == ["bar"], [f["pname"] for f in marks]
    assert marks[0]["level"] == "watch"


def t_backdoor_wording_is_judged_from_the_stored_text(e):
    e.issues.append(issue(4, "CVE-2026-0004", "bar", ["==1.0"], "1.0", title="An update for bar"))
    e.issues[-1]["suggestions"][0]["description"] = "ZZDESC a backdoor was found in bar 1.0."
    # A description that is not text must not switch the title off as well.
    e.issues.append(issue(5, "CVE-2026-0005", "curl", ["==8.23.0"], "8.23.0", title="Backdoor in the curl release tarball"))
    e.issues[-1]["suggestions"][0]["description"] = ["not", "text"]
    e.write()
    e.check()
    for pname in ("bar", "curl"):
        assert [f for f in e.findings() if f["pname"] == pname and f["type"] == "malicious-unconfirmed"], pname
    with open(os.path.join(e.state, "issues.json"), encoding="utf-8") as f:
        sugs = [s for it in json.load(f)["issues"].values() for s in it["sug"]]
    assert all("desc" in s and "mal" not in s for s in sugs), "the copy keeps the text, the verdict is made when matching"
    outs = [e.run(*a).stdout for a in (["status"], ["list", "--all"], ["show", "4"], ["export", "--all", "--with-text"])]
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as f:
        outs.append(f.read())
    for out in outs + e.calls():
        assert "ZZDESC" not in out, "the stored description is for matching only"


def t_copy_from_before_the_text_was_kept_still_counts(e):
    e.check()
    path = os.path.join(e.state, "issues.json")
    with open(path, encoding="utf-8") as f:
        cache = json.load(f)
    for it in cache["issues"].values():
        for s in it["sug"]:
            del s["desc"]
            s["mal"] = s["cve"] == "CVE-2026-0002"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cache, f)
    with open(os.path.join(e.fx, "tracker.json"), "w") as f:
        f.write("garbage")  # so the copy is what gets matched, not a fresh page
    e.check()
    assert e.find("bar")["type"] == "malicious-unconfirmed", "the answer stored with an old record is not thrown away, and it confirms nothing"


def t_kev_cwe_of_planted_code_is_malicious_without_a_classifier(e):
    """KEV marks planted code by its CWE (CWE-506 and its kind): that is
    data, not wording, so it is confirmed without any classifier."""
    e.kev[0]["cwes"] = ["CWE-506"]
    e.write()
    e.check()
    foo = e.find("foo")
    assert foo["level"] == "critical" and foo["type"] == "malicious", (foo["level"], foo["type"])
    assert "What to do: this version carries malicious code" in e.run("show", foo["id"]).stdout


def t_malicious_names_the_finding_that_is_also_in_kev(e):
    e.issues[0]["suggestions"].append(dict(e.issues[0]["suggestions"][0], cve_id="CVE-2026-0009",
                                           title="Backdoor in the foo release tarball"))
    e.write()
    e.check()
    foo = e.find("foo")
    assert foo["level"] == "critical" and foo["type"] == "exploited", "an exploited one keeps its own name while the wording is not confirmed"
    classifier(e, rules=[("foo release tarball", 0.97)])
    e.check()
    foo = e.find("foo")
    assert foo["level"] == "critical" and foo["type"] == "malicious", foo["type"]
    assert "What to do: this version carries malicious code" in e.run("show", foo["id"]).stdout, "the advice follows the confirmed wording"


def t_insecure_mark_survives_a_channel_bump(e):
    def mark():
        return [f for f in e.findings() if f["type"] == "insecure" and f["pname"] == "bar"][0]

    e.put("pkg-nixos-26.05.json", packages(bar={"name": "bar-1.0", "meta": {"insecure": True}}))
    e.check()
    assert mark()["state"] == "open"
    # The usual fate of an insecure package: the channel drops it. The machine did not change.
    e.put("pkg-nixos-26.05.json", packages(bar=None))
    new_release(e, "nixos-26.05", "nixos-26.05-second")
    e.check()
    assert e.status()["sources"]["channel index"]["detail"].endswith("nixos-26.05-second"), "the test did move the channel"
    assert mark()["state"] == "open", "the index stopped naming the version, the version is still installed"
    # The same version shown without the mark is nixpkgs taking the mark back.
    e.put("pkg-nixos-26.05.json", packages())
    new_release(e, "nixos-26.05", "nixos-26.05-third")
    e.check()
    assert mark()["state"] == "resolved"


def t_insecure_mark_closes_when_the_version_leaves(e):
    e.inventory.append("bar-0.9")
    e.put("pkg-nixos-26.05.json", packages(bar={"name": "bar-1.0", "meta": {"insecure": True}}))
    e.write()
    e.check()
    e.put("pkg-nixos-26.05.json", packages(bar=None))
    new_release(e, "nixos-26.05", "nixos-26.05-second")
    e.inventory.remove("bar-1.0")  # another version of the same package stays
    e.write()
    e.check()
    assert [f for f in e.findings() if f["type"] == "insecure"][0]["state"] == "resolved"


def t_insecure_mark_comes_back_with_the_version(e):
    def mark():
        return [f for f in e.findings() if f["type"] == "insecure"][0]

    e.put("pkg-nixos-26.05.json", packages(bar={"name": "bar-1.0", "meta": {"insecure": True}}))
    e.check()
    e.put("pkg-nixos-26.05.json", packages(bar=None))
    new_release(e, "nixos-26.05", "nixos-26.05-second")
    e.inventory.remove("bar-1.0")
    e.write()
    e.check()
    assert mark()["state"] == "resolved"
    # A rollback: the version is back, the channel that dropped bar took no mark back.
    e.inventory.append("bar-1.0")
    e.write()
    e.check()
    assert mark()["state"] == "open", "the version that nixpkgs marked insecure is installed again"
    assert mark()["events"][-1]["text"] == "found again", mark()["events"][-1]
    # Gone again, and this time the index shows the very version without the mark: it stays closed.
    e.inventory.remove("bar-1.0")
    e.write()
    e.check()
    e.put("pkg-nixos-26.05.json", packages())
    new_release(e, "nixos-26.05", "nixos-26.05-third")
    e.inventory.append("bar-1.0")
    e.write()
    e.check()
    assert mark()["state"] == "resolved", "nixpkgs took the mark back"


def index_file(e, release):
    return os.path.join(e.root, "cache", "index", f"{release}.idx")


def index_files(e):
    """The releases whose index is kept, by name."""
    d = os.path.join(e.root, "cache", "index")
    return {n[:-4] for n in os.listdir(d) if n.endswith(".idx")} if os.path.isdir(d) else set()


def t_index_copy_without_insecure_marks_is_fetched_again(e):
    """A kept index of another layout (an older one had no insecure marks)
    is no copy, and neither is one that does not read: both are downloaded
    again in the same run, not read as "nothing is marked" or as no channel."""
    for damage in ("older layout", "cut short"):
        env = e if damage == "older layout" else Env()
        try:
            env.check()
            env.put("pkg-nixos-26.05.json", packages(bar={"name": "bar-1.0", "meta": {"insecure": True}}))
            path = index_file(env, "nixos-26.05-fixture")
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if damage == "older layout":
                text = text.replace("seqnix package index 1\n", "seqnix package index 0\n")
            else:
                text = text[:-5]
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            env.check()
            row = env.status()["sources"]["channel index"]
            assert row["ok"] and "nixos-26.05-fixture" in row["detail"], (damage, row)
            assert [f for f in env.findings() if f["type"] == "insecure"], f"{damage}: a copy that does not read is no copy"
        finally:
            if env is not e:
                env.close()


def index_downloads(e, release=None):
    """The package indexes downloaded so far (releases.nixos.org), of one release or all."""
    path = os.path.join(e.fx, "requests.log")
    urls = open(path).read().split() if os.path.exists(path) else []
    return [u for u in urls if u.startswith("https://releases.nixos.org/") and u.endswith("/packages.json.br")
            and (release is None or f"/{release}/" in u)]


def channel_asks(e):
    path = os.path.join(e.fx, "requests.log")
    urls = open(path).read().split() if os.path.exists(path) else []
    return [u for u in urls if u.startswith("https://channels.nixos.org/")]


def t_channel_is_asked_daily_and_downloaded_only_for_a_new_release(e):
    """The channel is asked for its newest release once a day whatever the
    findings (it was every 7 days, daily only while something serious was
    open), and its index is downloaded only for a release not at hand."""
    e.check()
    assert len(index_downloads(e)) == 1 and len(channel_asks(e)) == 1
    e.check(extra={"SEQNIX_TEST_NOW": stamp(0.5)})
    assert len(channel_asks(e)) == 1, "asked at most once in 20 hours"
    e.check(extra={"SEQNIX_TEST_NOW": stamp(1)})
    assert len(channel_asks(e)) == 2, "asked again the next day, with nothing serious open"
    assert len(index_downloads(e)) == 1, "the same release: not downloaded again"
    with open(os.path.join(e.fx, "pkg-nixos-26.05.release"), "w") as f:
        f.write("nixos-26.05.400.abcdefabcdef")
    e.put("pkg-nixos-26.05.json", packages(foo="foo-1.2.2"))
    e.check(extra={"SEQNIX_TEST_NOW": stamp(2)})
    assert index_downloads(e, "nixos-26.05.400.abcdefabcdef"), "a new release the day it appears"
    assert "nixos-26.05.400.abcdefabcdef" in e.status()["sources"]["channel index"]["detail"]
    assert index_files(e) == {"nixos-26.05.400.abcdefabcdef"}, ("the release no label names is removed", index_files(e))
    # A time of the last ask ahead of the clock (the clock moved back) is no time.
    path = os.path.join(e.root, "cache", "pkgindex.json")
    with open(path, encoding="utf-8") as f:
        index = json.load(f)
    index["stable"]["checked"] = stamp(30)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(index, f)
    n = len(channel_asks(e))
    e.check(extra={"SEQNIX_TEST_NOW": stamp(2)})
    assert len(channel_asks(e)) == n + 1, "asked again"


def t_channel_that_cannot_be_asked_keeps_a_recent_copy(e):
    """The channel cannot be asked, or its newer release cannot be
    downloaded, while the copy was confirmed less than 7 days ago: the copy
    is used, the row says which and the check is full (before the daily ask
    such a copy was not asked about at all). A channel that answers that it
    does not exist is an answer. After 7 days it is the source's failure."""
    e.check()
    status = os.path.join(e.fx, "pkg-nixos-26.05.json.status")
    with open(status, "w") as f:
        f.write("503")
    e.check(extra={"SEQNIX_TEST_NOW": stamp(1)})
    st = e.status()
    row = st["sources"]["channel index"]
    assert row["ok"] and "could not ask for a newer release (package index nixos-26.05 answered 503)" in row["detail"], row
    assert "the copy of nixos-26.05-fixture is used" in row["detail"], row
    assert st["last_success"] == st["last_attempt"], "a full check"
    assert e.find("foo")["fix"], "the copy still answers whether updating helps"
    # The channel answers with a newer release whose index cannot be read.
    os.unlink(status)
    with open(os.path.join(e.fx, "pkg-nixos-26.05.release"), "w") as f:
        f.write("nixos-26.05.400.abcdefabcdef")
    with open(os.path.join(e.fx, "pkg-release-nixos-26.05.400.abcdefabcdef.json"), "w") as f:
        f.write("not an index")
    e.check(extra={"SEQNIX_TEST_NOW": stamp(2)})
    row = e.status()["sources"]["channel index"]
    assert row["ok"] and "the newer release nixos-26.05.400.abcdefabcdef could not be downloaded" in row["detail"], row
    e.check(extra={"SEQNIX_TEST_NOW": stamp(7.5)})
    row = e.status()["sources"]["channel index"]
    assert not row["ok"] and "is used" not in row["error"], ("trusted for 7 days only", row)
    # Gone: no copy stands in for a channel that says it does not exist.
    os.unlink(os.path.join(e.fx, "pkg-release-nixos-26.05.400.abcdefabcdef.json"))
    os.unlink(os.path.join(e.fx, "pkg-nixos-26.05.release"))
    e.check(extra={"SEQNIX_TEST_NOW": stamp(8)})
    assert e.status()["sources"]["channel index"]["ok"]
    os.rename(os.path.join(e.fx, "pkg-nixos-26.05.json"), os.path.join(e.fx, "away.json"))
    e.check(extra={"SEQNIX_TEST_NOW": stamp(9)})
    row = e.status()["sources"]["channel index"]
    assert not row["ok"] and "there is no channel nixos-26.05" in row["error"], row


def t_store_files_go_only_when_every_copy_was_read_and_saved(e):
    """A pkgindex.json that cannot be read names nothing this run can see:
    with the channel unreachable as well, no package index on disk is
    removed (it is not an empty copy). A package index that cannot be
    written ends the run, and nothing more is downloaded in it."""
    e.check()
    before = index_files(e)
    with open(os.path.join(e.root, "cache", "pkgindex.json"), "w") as f:
        f.write("{")
    with open(os.path.join(e.fx, "pkg-nixos-26.05.json.status"), "w") as f:
        f.write("503")
    e.check(extra={"SEQNIX_TEST_NOW": stamp(1)})
    assert not e.status()["sources"]["channel index"]["ok"]
    assert index_files(e) == before, (before, index_files(e))
    # The folder cannot be written: the run ends, one download only.
    full = Env()
    try:
        pins_world(full, days=3)
        folder = os.path.join(full.root, "cache", "index")
        os.makedirs(folder)
        os.chmod(folder, 0o500)
        try:
            r = full.check()
        finally:
            os.chmod(folder, 0o700)
        st = full.status()
        assert r.returncode != 0 and "cannot write the package index" in st["sources"]["internal error"]["error"], (r.returncode, st["sources"].get("internal error"))
        assert len(index_downloads(full)) == 1, index_downloads(full)
    finally:
        full.close()



def t_one_download_serves_the_wait_the_pin_and_the_channel(e):
    """The release N days old is also a pin: its index is downloaded once.
    Its insecure marks are kept with it but never read as a channel's, until
    the channel's newest release is that very release: then they count, and
    nothing is downloaded for it. A file no label names any more is removed,
    a file of something else in the folder is not."""
    lock = pins_world(e, days=3, mid_foo={"name": "foo-1.2.0", "meta": {"insecure": True}},
                      unstable_rev=U_MID.rsplit(".", 1)[1])
    e.check()
    st = e.status()
    assert U_MID in st["sources"][PINS_ROW]["detail"] and U_MID in st["sources"][DELAY_ROW]["detail"], st["sources"]
    assert len(index_downloads(e, U_MID)) == 1, index_downloads(e, U_MID)
    assert not [f for f in e.findings() if f["type"] == "insecure"], "a pin or the release N days old is no channel"
    pins = e.find("foo")["pins"]["labels"]
    assert pins["unstable"]["release"] == U_MID, pins
    with open(os.path.join(e.root, "cache", "index", "notes.txt"), "w") as f:
        f.write("not the tool's")
    # The channel moves back to that release (a release withdrawn): its own marks now count.
    with open(os.path.join(e.fx, "pkg-nixos-unstable.release"), "w") as f:
        f.write(U_MID)
    new_release(e, "nixos-unstable", U_MID)
    e.check()
    assert len(index_downloads(e, U_MID)) == 1, "at hand already: not downloaded again"
    assert [f for f in e.findings() if f["type"] == "insecure"], "the marks were kept with the release"
    # The wait and the pins off: only the newest releases stay, and the foreign file.
    e.put("config.json", {"channels": {"stable": "nixos-26.05", "unstable": "nixos-unstable"}})
    e.check()
    assert index_files(e) == {S_NEW, U_MID}, index_files(e)
    assert os.path.exists(os.path.join(e.root, "cache", "index", "notes.txt")), "not the tool's file: left alone"



def generations(e, table):
    gens = os.path.join(e.root, "gens")
    os.makedirs(gens)
    for n, names in table:
        with open(os.path.join(gens, f"system-{n}-link.txt"), "wb") as f:
            f.write(names if isinstance(names, bytes) else "\n".join(names).encode())
    return {"SEQNIX_TEST_GENERATIONS": gens}


def report_lines(e, fid):
    """The text rows of one finding on the report page."""
    e.run("html")
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        html = fh.read()
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))
    return dict(next(x for x in data["findings"] if x["id"] == fid)["lines"])


def t_exposure_window(e):
    """The page shows the day only: "or earlier" only when older saved
    generations could have had it too."""
    e.check(extra=generations(e, ((1, ["bar-1.0"]), (2, ["foo-1.2.0"]), (3, ["foo-1.2.0"]))))
    ex = e.find("foo")["exposure"]
    assert ex["gens"] == 2 and ex["first"] == 2 and ex["last"] == 3 and ex["of"] == 3, ex
    rows = report_lines(e, e.find("foo")["id"])
    assert "Present in" not in rows and rows.get("Installed since") == ex["since"], rows


def t_exposure_counts_older_affected_versions(e):
    e.check(extra=generations(e, ((1, ["foo-1.1.0"]), (2, ["foo-1.1.9"]), (3, ["foo-1.2.0"]), (4, ["foo-1.2.1"]))))
    ex = e.find("foo")["exposure"]
    assert ex["gens"] == 3 and ex["first"] == 1 and ex["last"] == 3, f"1.1.0 and 1.1.9 are below 1.2.1 as well: {ex}"


def t_exposure_reads_names_the_way_the_inventory_does(e):
    e.inventory.append("docker-runc-1.2.0")
    e.issues.append(issue(5, "CVE-2026-0005", "runc", ["<1.3"], "1.2.0"))
    e.kev.append(kev_entry("CVE-2026-0005", "Example", "runc", "runc Example Vulnerability"))
    e.write()
    e.check(extra=generations(e, ((1, ["foo-1.2.0-man", "docker-runc-1.2.0"]), (2, ["foo-1.2.0", "docker-runc-1.2.0"]))))
    ex = e.find("foo")["exposure"]
    assert ex["gens"] == 1 and ex["first"] == 2, f"a manual page is not the program: {ex}"
    ex = e.find("runc")["exposure"]
    assert ex["gens"] == 2, f"docker-runc is runc here as it is in the inventory: {ex}"


def t_exposure_trouble_never_costs_the_check(e):
    r = e.check(extra=generations(e, ((1, ["foo-1.2.0"]), (2, b"\xff\xfe\x00"), (3, ["foo-1.2.0"]))))
    st = e.status()
    assert r.returncode == 0 and "internal error" not in st["sources"], st["sources"].get("internal error")
    assert len(e.calls()) == 1, "the finding is critical whatever happened to one informational line"
    ex = e.find("foo")["exposure"]
    assert ex["gens"] == 2 and ex["unread"] == 1, ex
    assert "could not be read: 1" in e.run("show", e.find("foo")["id"]).stdout
    rows = report_lines(e, e.find("foo")["id"])
    assert rows.get("Installed since") == ex["since"] + " or earlier", f"an unread generation may be older: {rows}"


def t_exposure_is_dropped_when_the_finding_stops_being_urgent(e):
    gens = generations(e, ((1, ["foo-1.2.0"]),))
    e.check(extra=gens)
    assert e.find("foo")["exposure"]["gens"] == 1
    e.kev[0] = kev_entry("CVE-2026-7777", "Example", "Other", "Another Example Vulnerability")
    e.write()
    e.check(extra=gens)
    foo = e.find("foo")
    assert foo["level"] == "info" and "exposure" not in foo, "a line computed for an earlier level is stale"


def t_exposure_with_nothing_readable_says_so(e):
    e.check(extra=generations(e, ((1, b"\xff\xfe"), (2, b"\xff\xfe"))))
    assert "2 of 2 saved system generations could not be read" in e.run("show", e.find("foo")["id"]).stdout


def t_exposure_says_when_it_did_not_read_everything(e):
    e.check(extra=generations(e, tuple((n, ["foo-1.2.0"]) for n in range(1, 101))))
    ex = e.find("foo")["exposure"]
    assert ex["of"] == 80 and ex["skipped"] == 20 and ex["first"] == 21 == ex["oldest_kept"], ex
    assert "Only the newest 80 generations were read" in e.run("show", e.find("foo")["id"]).stdout


def t_exposure_reads_each_generation_once(e):
    """A generation never changes: what nix-store said about it is kept in
    the cache, and later checks do not ask again (80 generations were 80
    nix-store calls at every check while a finding was open)."""
    gens = os.path.join(e.root, "gens")
    os.makedirs(gens)
    def gen(n, names):
        target = os.path.join(e.root, "fakestore", f"system-{n}")
        os.makedirs(target)
        with open(os.path.join(target, "closure"), "w") as f:
            f.write("\n".join(store(x, n) for x in names) + "\n")
        os.symlink(target, os.path.join(gens, f"system-{n}-link"))
    gen(1, ["foo-1.2.0"])
    gen(2, ["foo-1.2.1"])
    log = os.path.join(e.root, "nix-store.log")
    stub = os.path.join(e.bin, "nix-store")
    with open(stub, "w") as f:
        f.write(f'#!/bin/sh\necho "$*" >> {shlex.quote(log)}\n[ "$1" = -qR ] || exit 2\nexec cat "$2/closure"\n')
    os.chmod(stub, 0o755)
    env = {"SEQNIX_TEST_GENERATIONS": gens, "SEQNIX_NIX_STORE": stub}
    asked = lambda: [l for l in open(log).read().splitlines() if l.startswith("-qR")] if os.path.exists(log) else []
    e.check(extra=env)
    ex = e.find("foo")["exposure"]
    assert ex["gens"] == 1 and ex["of"] == 2, ex
    assert len(asked()) == 2, asked()
    e.check(extra=env)
    assert len(asked()) == 2, ("asked again", asked())
    assert e.find("foo")["exposure"] == ex
    gen(3, ["foo-1.2.0"])
    os.remove(os.path.join(gens, "system-1-link"))
    e.check(extra=env)
    assert len(asked()) == 3, asked()
    ex = e.find("foo")["exposure"]
    assert ex["gens"] == 1 and ex["of"] == 2 and ex["first"] == 3, ex
    with open(os.path.join(e.root, "cache", "generations.json"), encoding="utf-8") as f:
        kept = json.load(f)["gens"]
    assert len(kept) == 2 and not any("system-1-link" in k for k in kept), sorted(kept)


def store(name, n=0):
    """A store path with a made-up hash: users are found through store paths."""
    return f"/nix/store/{chr(97 + n % 26) * 32}-{name}"


def users_world(e, sysn=0):
    """foo 1.2.0 (affected, in KEV) and 1.2.1 (not affected), a system-path
    whose programs are prog-a, prog-b and prog-c, and a nix-store stand-in
    answering from users.json: which programs reach which foo, or a failure."""
    e.inventory = [n for n in INVENTORY if not n.startswith("foo-")] + [
        store("foo-1.2.0", 1), store("foo-1.2.1", 2), store("system-path", sysn)]
    e.write()
    stub = os.path.join(e.bin, "nix-store")
    with open(stub, "w") as f:
        f.write('#!/bin/sh\nexec python3 -I "$(dirname "$0")/nix-store.py" "$@"\n')
    with open(stub + ".py", "w") as f:
        f.write("""import json, os, sys
cfg = json.load(open(os.environ["USERS_JSON"]))
with open(os.environ["USERS_JSON"] + ".log", "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\\n")
if cfg.get("fail"):
    sys.exit(1)
if cfg.get("garbage"):  # exits 0 with output that is no graph of the sets
    print("digraph G {\\n}")
    sys.exit(0)
args = sys.argv[1:]
base = os.path.basename
if args[:2] == ["-q", "--graph"]:
    # As nix-store draws it: an edge from a reference to the path that refers to it.
    print("digraph G {")
    for top in args[2:]:
        print(f'"{base(top)}" [label = "x", shape = box];')
        if not top.endswith("-system-path"):
            continue  # a unit holder: its edges come from "edges"
        for prog in cfg["programs"]:
            print(f'"{base(prog)}" -> "{base(top)}" [color = "red"];')
    for a, b in cfg.get("edges", []):
        print(f'"{a}" -> "{b}" [color = "black"];')
    for path, progs in cfg["closure"].items():
        for prog in progs:
            print(f'"{base(path)}" -> "{base(prog)}" [color = "black"];')
        # A library that uses it, used by a file no program uses: neither is a program.
        print(f'"{base(path)}" -> "{"m" * 32}-libmid-2.0" [color = "black"];')
        print(f'"{"m" * 32}-libmid-2.0" -> "{"n" * 32}-unused-1.0" [color = "black"];')
    print("}")
else:
    sys.exit(2)
""")
    os.chmod(stub, 0o755)
    return {"USERS_JSON": os.path.join(e.root, "users.json"), "SEQNIX_NIX_STORE": stub}


def put_users(e, closure, fail=False, garbage=False, edges=()):
    """`edges`: more references, (path, the path that refers to it), as store names."""
    progs = {p: store(p + "-1.0", 20 + i) for i, p in enumerate(["prog-a", "prog-b", "prog-c"])}
    with open(os.path.join(e.root, "users.json"), "w") as f:
        json.dump({"fail": fail, "garbage": garbage, "programs": list(progs.values()), "edges": list(edges),
                   "closure": {store(k, n): [progs[p] for p in v] for (k, n), v in closure.items()}}, f)


def stub_calls(e):
    p = os.path.join(e.root, "users.json.log")
    return open(p).read().count("\n") if os.path.exists(p) else 0


def t_users_are_per_version_and_follow_the_system(e):
    env = users_world(e)
    put_users(e, {("foo-1.2.0", 1): ["prog-a"], ("foo-1.2.1", 2): ["prog-b", "prog-c"]})
    e.check(extra=env)
    f = e.find("foo")
    assert f["version_users"] == {"foo 1.2.0": ["prog-a"], "foo 1.2.1": ["prog-b", "prog-c"]}, f.get("version_users")
    assert f["users"] == ["prog-a"], "users are the programs behind the affected version only"
    assert f.get("users_basis"), "what the answer depends on is stored"
    assert stub_calls(e) == 1, ("one nix-store call for every finding and version", stub_calls(e))
    out = e.run("show", f["id"], extra=env).stdout
    assert "Installed: foo 1.2.0 (affected), 1.2.1 (not affected)" in out, out
    assert "Used by: prog-a\n" in out, out
    calls = stub_calls(e)
    e.check(extra=env)
    assert stub_calls(e) == calls, "an unchanged system is not asked again"
    # An update: prog-a moved to 1.2.1, which shows as a new system-path.
    env = users_world(e, sysn=5)
    put_users(e, {("foo-1.2.0", 1): [], ("foo-1.2.1", 2): ["prog-a", "prog-b", "prog-c"]})
    e.check(extra=env)
    f = e.find("foo")
    assert f["version_users"] == {"foo 1.2.0": [], "foo 1.2.1": ["prog-a", "prog-b", "prog-c"]}, \
        f"the users follow the system, not the day the finding appeared: {f.get('version_users')}"
    assert f["users"] == [], f["users"]
    # nix-store fails: no answer, and no basis, so the next check asks again.
    env = users_world(e, sysn=6)
    put_users(e, {}, fail=True)
    calls = stub_calls(e)
    e.check(extra=env)
    f = e.find("foo")
    assert f["users"] is None and "users_basis" not in f, f
    assert stub_calls(e) - calls == 1, \
        f"after one failure the check asks nothing more about users: {stub_calls(e) - calls} calls"
    put_users(e, {("foo-1.2.0", 1): ["prog-c"], ("foo-1.2.1", 2): []})
    e.check(extra=env)
    f = e.find("foo")
    assert f["users"] == ["prog-c"] and f.get("users_basis"), f"a failed answer is asked again: {f}"
    # The report carries the rows the page draws.
    e.run("html", extra=env)
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        html = fh.read()
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))
    card = next(x for x in data["findings"] if x["id"] == f["id"])
    rows = {(r["name"], r["version"]): (r["verdict"], r["users"]) for r in card["versions"]}
    assert rows == {("foo", "1.2.0"): ("affected", ["prog-c"]), ("foo", "1.2.1"): ("unaffected", [])}, rows
    assert card["latest"] and card["latest"][0]["release"] == "nixos-26.05-fixture", card["latest"]
    # Every label and every level is explained on the page.
    for x in data["findings"]:
        assert x["tags"] and all(text and tip for text, tip in x["tags"]), f"a label without help: {x['tags']}"
    assert [l[0] for l in data["help"]["levels"]] == ["critical", "high", "watch", "info"], data["help"]
    assert all(len(l) == 3 and l[2] for l in data["help"]["levels"]), data["help"]

def t_services_that_pull_a_version_in_are_named(e):
    """A version that only a service pulls in names the service (a NixOS
    unit, a home-manager unit, a package whose own units the system links),
    never "no direct users": open-webui ran the Brotli decoder of
    brotlicffi as a system service, and the card said nothing used it. What
    every unit refers to (the default PATH), a restart trigger and
    home-manager's activation (it holds every program it installs) name no
    service."""
    env = users_world(e)
    e.inventory += [store("system-units", 3), store("home-manager-files", 4)]
    e.write()
    b = lambda name, n=0: os.path.basename(store(name, n))
    edges = []
    for i in range(10):
        edges += [(b(f"unit-d{i}.service", 5), b("system-units", 3)),
                  (b(f"daemon{i}-1.0", 6), b(f"unit-d{i}.service", 5)),
                  (b("coreutils-9.11", 7), b(f"unit-d{i}.service", 5))]
    edges += [
        # foo 1.2.0 runs in the web app's Python, through the unit's script.
        (b("unit-webapp.service", 5), b("system-units", 3)),
        (b("unit-script-webapp-start", 8), b("unit-webapp.service", 5)),
        (b("webapp-2.0", 9), b("unit-script-webapp-start", 8)),
        (b("pyenv-3.13", 10), b("webapp-2.0", 9)),
        (b("foo-1.2.0", 1), b("pyenv-3.13", 10)),
        (b("foo-1.2.0", 1), b("coreutils-9.11", 7)),
        # coreutils ships units of its own too (as systemd does): still common.
        (b("coreutils-9.11", 7), b("system-units", 3)),
        # foo 1.2.1: a trigger, home-manager's activation, a home-manager
        # unit, a home-manager file that is no unit and a package with units
        # of its own.
        (b("X-Restart-Triggers-d3", 11), b("unit-d3.service", 5)),
        (b("foo-1.2.1", 2), b("X-Restart-Triggers-d3", 11)),
        (b("unit-home-manager-me.service", 5), b("system-units", 3)),
        (b("home-manager-generation", 12), b("unit-home-manager-me.service", 5)),
        (b("system-path"), b("home-manager-generation", 12)),
        (b("foo-1.2.1", 2), b("home-manager-generation", 12)),
        (b("syncer.service", 13), b("home-manager-files", 4)),
        (b("syncer-0.5", 14), b("syncer.service", 13)),
        (b("foo-1.2.1", 2), b("syncer-0.5", 14)),
        (b("hm_dbus1services.service", 15), b("home-manager-files", 4)),
        (b("foo-1.2.1", 2), b("hm_dbus1services.service", 15)),
        (b("upowerish-1.0", 16), b("system-units", 3)),
        (b("foo-1.2.1", 2), b("upowerish-1.0", 16)),
        # The man pages of what is installed, which a service indexes: a
        # view of the installed packages, not what the service runs.
        (b("unit-mandb.service", 5), b("system-units", 3)),
        (b("man-paths", 18), b("unit-mandb.service", 5)),
        (b("foo-1.2.1", 2), b("tool3-1.0", 19)),
    ]
    for i in range(20):
        edges += [(b(f"tool{i}-1.0", 19), b("system-path")), (b(f"tool{i}-1.0", 19), b("man-paths", 18))]
    put_users(e, {("foo-1.2.0", 1): [], ("foo-1.2.1", 2): ["prog-b"]}, edges=edges)
    e.check(extra=env)
    f = e.find("foo")
    assert f["version_services"] == {"foo 1.2.0": ["webapp.service"], "foo 1.2.1": ["syncer.service", "upowerish"]}, \
        f.get("version_services")
    assert f["version_users"] == {"foo 1.2.0": [], "foo 1.2.1": ["prog-b", "tool3"]}, f.get("version_users")
    assert f["users"] == [] and f["services"] == ["webapp.service"], (f["users"], f["services"])
    assert stub_calls(e) == 1, ("the services come from the same one graph", stub_calls(e))
    out = e.run("show", f["id"], extra=env).stdout
    assert "Used by: the background service webapp.service\n" in out, out
    # The page draws the services beside the programs.
    e.run("html", extra=env)
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        html = fh.read()
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))
    card = next(x for x in data["findings"] if x["id"] == f["id"])
    rows = {r["version"]: (r["users"], r["services"]) for r in card["versions"]}
    assert rows == {"1.2.0": ([], ["webapp.service"]), "1.2.1": (["prog-b", "tool3"], ["syncer.service", "upowerish"])}, rows
    # No service: the card says so in the new words.
    put_users(e, {("foo-1.2.0", 1): [], ("foo-1.2.1", 2): []})
    e.inventory.append(store("user-units", 17))
    e.write()
    e.check(extra=env)
    f = e.find("foo")
    assert f["services"] == [], f["services"]
    out = e.run("show", f["id"], extra=env).stdout
    assert "Used by: no program or background service found that uses it\n" in out, out


def t_users_from_output_that_is_no_graph_are_no_answer(e):
    """nix-store answers, but not with a graph of the top-level sets: that
    is "could not say" (null, no basis, asked again), never "no program uses it"."""
    env = users_world(e)
    put_users(e, {("foo-1.2.0", 1): ["prog-a"]}, garbage=True)
    e.check(extra=env)
    f = e.find("foo")
    assert f["users"] is None and "users_basis" not in f, f
    put_users(e, {("foo-1.2.0", 1): ["prog-a"]})
    e.check(extra=env)
    assert e.find("foo")["users"] == ["prog-a"], e.find("foo")



def t_report_groups_by_what_to_do(e):
    """The page groups the open findings by an action id and shows the
    advice of the first finding of a group as the group's advice: every id
    the tool writes has a title on the page, the advice of one id is one
    text (a hint from the settings shows as written), and a malicious
    version is never told to be checked by hand. The risk rows are drawn
    from values, not read from sentences: they are the stored ones."""
    e.issues.append(issue(4, "CVE-2026-0004", "bar", ["==1.0"], "1.0", title="Malicious code was added to the bar release tarball (backdoor)"))
    e.issues[-1]["suggestions"][0]["description"] = "A backdoor in bar 1.0."
    e.write()
    classifier(e, rules=[("bar release tarball", 0.97)])
    with open(os.path.join(e.fx, "config.json"), encoding="utf-8") as fh:
        cfg = json.load(fh)
    cfg.update(channels={"main": "nixos-26.05"}, hints={"update": "UPDATE-HINT", "kernel": "KERNEL-HINT"})
    e.put("config.json", cfg)
    e.check()
    e.check(kernel="6.18.30")
    e.run("html")
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        html = fh.read()
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))
    script = re.search(r"<script>(.*?)</script>\n</body>", html, re.S).group(1)
    titled = re.findall(r"\['([a-z-]+)', '", re.search(r"var ACTIONS = \[(.*?)\];", script, re.S).group(1))
    assert data.get("generated"), "the page knows when it was built"
    stored = {f["id"]: f for f in e.findings()}
    advice = {}
    for x in data["findings"]:
        assert x["action"] in titled, f"{x['id']}: the page has no title for the action {x['action']!r}"
        assert advice.setdefault(x["action"], x["what"]) == x["what"], f"two texts for {x['action']}: {advice[x['action']]!r}, {x['what']!r}"
        f = stored[x["id"]]
        assert [c["id"] for c in x["cves"]] == [c["id"] for c in f["cves"]], x["cves"]
        for c, s in zip(x["cves"], f["cves"]):
            assert c["kev"] == ((s.get("kev") or {}).get("added") or ""), (c, s)
            assert c["epss"] == ((s.get("epss") or [None])[0]), (c, s)
        assert x["confidence"][0] == f["confidence"] and x["confidence"][1], x["confidence"]
        assert x["type"] and x["type"] != f["type"], f"the type is shown in words: {x['type']!r}"
        assert not any(k in ("Type", "Vulnerability", "Confidence", "First seen") for k, _ in x["lines"]), "drawn from values, not listed twice"
        assert not any(k == "History" for k, _ in x["lines"]), "the history is a table of its own, not a line"
        hist = x["history"]
        assert bool(hist) == (len(f["events"]) > 1), f"{x['id']}: a history of one event repeats the row: {hist} {f['events']}"
        assert not hist or len(hist) == len(f["events"]), (hist, f["events"])
    by = {stored[x["id"]]["pname"]: x for x in data["findings"] if not stored[x["id"]]["type"].startswith("malicious")}
    by["bar"] = next(x for x in data["findings"] if stored[x["id"]]["type"] == "malicious")
    assert by["foo"]["action"] == "update" and by["foo"]["what"] == "UPDATE-HINT", by["foo"]
    assert by["linux"]["action"] == "kernel" and by["linux"]["what"] == "KERNEL-HINT", by["linux"]
    assert by["bar"]["action"].startswith("malicious-"), f"a malicious version is not something to check by hand: {by['bar']['action']}"


def t_report_opens_with_the_levels_of_the_settings(e):
    """report_levels chooses the levels the page opens with, in ids; without
    it they are critical, high and medium, and settings that cannot be read
    open the page as without it. The findings on the page are the same."""
    e.write()
    e.put("config.json", {"channels": {"main": "nixos-26.05"}})
    e.check()

    def page():
        e.run("html")
        with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
            return json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', fh.read(), re.S).group(1))

    plain = page()
    assert plain["levels_shown"] == ["critical", "high", "watch"], plain["levels_shown"]
    e.put("config.json", {"channels": {"main": "nixos-26.05"}, "report_levels": ["high", "critical", "high"]})
    chosen = page()
    assert sorted(chosen["levels_shown"]) == ["critical", "high"], chosen["levels_shown"]
    assert [f["id"] for f in chosen["findings"]] == [f["id"] for f in plain["findings"]], "only how the page opens changes"
    e.put("config.json", {"channels": {"main": "nixos-26.05"}, "report_levels": []})
    broken = page()
    assert broken["levels_shown"] == ["critical", "high", "watch"], broken["levels_shown"]


def t_report_keeps_used_by_of_an_older_history(e):
    """A history written before users per version (or a closed finding, never
    merged again) has `users` and no users per version: the report and the card
    still say who uses it."""
    e.check()
    path = os.path.join(e.state, "findings.json")
    with open(path, encoding="utf-8") as fh:
        store = json.load(fh)
    f = store["findings"]["T:NIXPKGS-2026-0001:foo"]
    f.pop("version_users", None)
    f.pop("users_basis", None)
    f["users"] = ["old-program"]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(store, fh)
    assert "Used by: old-program" in e.run("show", f["id"]).stdout
    e.run("html")
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        html = fh.read()
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))
    card = next(x for x in data["findings"] if x["id"] == f["id"])
    assert ["Used by", "old-program"] in card["lines"], card["lines"]


def t_levels_are_shown_as_medium_and_low(e):
    """The levels `watch` and `info` keep their ids in the files (an ignore
    stores the level it was made at) and are shown as "medium" and "low": in
    the list, the card, the export, the report and the choices of
    --min-level. Events older builds wrote in the old words are read in the
    new ones, and nothing else in an event changes."""
    e.check()
    path = os.path.join(e.state, "findings.json")
    with open(path, encoding="utf-8") as fh:
        store = json.load(fh)
    bar = store["findings"]["T:NIXPKGS-2026-0002:bar"]
    assert bar["level"] == "info", "the id in the file stays"
    bar["level"] = "watch"
    kept = ["the watch level stays", "found, level: watchdog", "gefunden, Stufe: watch", "found, level: high"]
    bar["events"] = [{"at": bar["first_seen"], "text": t} for t in
                     ["found, level: info", "level raised: info \u2192 watch", "level lowered: high \u2192 watch",
                      "level raised: ? \u2192 info"] + kept]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(store, fh)
    new = ["found, level: low", "level raised: low \u2192 medium", "level lowered: high \u2192 medium", "level set: low"]
    # The choices of --min-level are the shown words, and each one is a floor.
    def listed(*args):
        r = e.run("list", *args)
        assert r.returncode == 0, r.stderr
        return {p: [l for l in r.stdout.splitlines() if f" {p} " in l + " "] for p in ("foo", "bar", "openssh")}
    rows = listed("--min-level", "medium")
    assert rows["foo"] and rows["bar"] and not rows["openssh"], f"--min-level medium is a floor, not 'everything': {rows}"
    assert "MED" in rows["bar"][0] and "WATCH" not in rows["bar"][0], rows["bar"]
    rows = listed("--min-level", "low")
    assert rows["bar"] and rows["openssh"] and "LOW" in rows["openssh"][0], rows
    assert not listed("--min-level", "high")["bar"]
    for old in ("watch", "info"):
        r = e.run("list", "--min-level", old)
        assert r.returncode == 2 and "invalid choice" in r.stderr, f"--min-level {old}: {r.returncode} {r.stderr}"
    brief = e.run().stdout
    assert re.search(r"Open: \d+ critical, \d+ high, 1 medium, 1 low", brief) and "watch" not in brief, brief
    # What the status leaves out is said in words, after a blank line, and
    # each command does what its line says ("the rest: ..." said neither).
    tail = ["", "  Medium and low findings are not listed above:",
            "    seqnix list                   open findings, medium and up",
            "    seqnix list --min-level low   every open finding",
            "    seqnix list --all             everything, closed and ignored too"]
    lines = brief.splitlines()
    at = lines.index(tail[1])
    assert lines[at - 1:at + 4] == tail, lines
    assert listed() == listed("--min-level", "medium"), "seqnix list is the open findings from medium up"
    # The card and the export.
    card = e.run("show", bar["id"]).stdout
    assert f"{bar['id']} · MED · bar" in card and "Level: medium" in card, card
    # One line per event under the label, oldest first, the date in front.
    lines = card.splitlines()
    at = lines.index("  History:")
    events = [l for l in lines[at + 1:] if l.startswith("    ")]
    day = events[0][4:14] if events else ""  # the local day of first_seen
    assert re.fullmatch(r"\d{4}-\d\d-\d\d", day), events
    assert events == [f"    {day}  {t}" for t in new + kept], events
    hist = "\n".join(events)
    assert "level: info" not in hist and "watch \u2192" not in hist and "\u2192 watch" not in hist and "\u2192 info" not in hist, hist
    out = e.run("export", "--min-level", "medium").stdout
    ex = out.splitlines()
    at = ex.index("- History:", next(i for i, l in enumerate(ex) if l.startswith(f"## {bar['id']} ")))
    assert ex[at + 1:at + 1 + len(new + kept)] == [f"  - {day} {t}" for t in new + kept], ex[at:at + 10]
    # More than eight events: the newest eight, and how many are left out.
    with open(path, encoding="utf-8") as fh:
        store = json.load(fh)
    store["findings"]["T:NIXPKGS-2026-0002:bar"]["events"].append({"at": bar["first_seen"], "text": "found again"})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(store, fh)
    lines = e.run("show", bar["id"]).stdout.splitlines()
    at = lines.index("  History:")
    assert lines[at + 1] == "    1 earlier event not shown" and lines[at + 2] == f"    {day}  {new[1]}" and lines[at + 9] == f"    {day}  found again", lines[at:at + 11]
    store["findings"]["T:NIXPKGS-2026-0002:bar"]["events"].pop()
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(store, fh)
    assert f"## {bar['id']} · MED · bar" in out and "found, level: low" in out and "openssh" not in out, out
    # The report: the words by id, the label, the history line and the copy text.
    e.run("html")
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        html = fh.read()
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))
    assert data["level_words"] == {"critical": "critical", "high": "high", "watch": "medium", "info": "low"}, data["level_words"]
    assert [l[1] for l in data["help"]["levels"]] == ["CRIT", "HIGH", "MED", "LOW"], data["help"]["levels"]
    assert "own grade" in data["help"]["note"] and "several things" in data["help"]["note"], "the help says a level is the tool's own grade of several things"
    rc = next(x for x in data["findings"] if x["id"] == bar["id"])
    assert rc["level"] == "watch" and rc["level_label"] == "MED", (rc["level"], rc["level_label"])
    # The page splits the tool's own level texts into badge labels, and
    # shows any other text whole.
    rows = [(r["what"], [l[1] for l in r["levels"]]) for r in rc["history"]]
    assert rows == [("Found", ["LOW"]), ("Level raised", ["LOW", "MED"]), ("Level lowered", ["HIGH", "MED"]),
                    ("Level set", ["LOW"]), ("The watch level stays", []), ("Found, level: watchdog", []),
                    ("Gefunden, Stufe: watch", []), ("Found", ["HIGH"])], rows
    assert [l[0] for r in rc["history"] for l in r["levels"]] == ["info", "info", "watch", "high", "watch", "info", "high"], rc["history"]
    assert "· MED ·" in rc["md"] and "found, level: low" in rc["md"] and "level: info" not in rc["md"], rc["md"]
    # An ignore names the level in the shown word and keeps the id: a word
    # there would have no rank, and the ignore would stop holding.
    r = e.run("ignore", bar["id"], "--reason", "not used")
    assert r.returncode == 0 and "is ignored at level medium" in r.stdout, r.stdout + r.stderr
    with open(os.path.join(e.state, "ignore.json"), encoding="utf-8") as fh:
        assert json.load(fh)[bar["id"]]["level"] == "watch"
    assert not listed("--min-level", "low")["bar"] and listed("--state", "ignored", "--min-level", "low")["bar"], "the ignore holds"
    r = e.run("ignore", bar["id"], "--undo")
    assert r.returncode == 0, r.stderr
    # A check writes the history in the new words, and the ids as they were.
    e.check()
    bar = e.find("bar")
    texts = [x["text"] for x in bar["events"]]
    assert bar["level"] == "info" and all(t in texts for t in new + kept), (bar["level"], texts)
    assert not any(t in texts for t in ("found, level: info", "level raised: ? \u2192 info")), texts


# The ways to turn a string into markup or code in a page. The CSP already
# refuses eval and friends, and Trusted Types refuse the HTML sinks in a
# browser that has them: this scan is for the others.
HTML_SINKS = [r"\binnerHTML\b", r"\bouterHTML\b", r"\binsertAdjacentHTML\b", r"\bdocument\.write", r"\bDOMParser\b",
              r"\bcreateContextualFragment\b", r"\bsetHTMLUnsafe\b", r"\bparseHTMLUnsafe\b", r"\bsrcdoc\b",
              r"\beval\s*\(", r"\bFunction\s*\(", r"\bsetInterval\b", r"setTimeout\s*\(\s*['\"`]", r"javascript:",
              r"\.href\s*=", r"\.style\s*=", r"\.cssText\b"]


def check_page_script(html, what):
    """The rules of every page of the tool: Trusted Types in the CSP, no way
    to make markup or code from a string, elements and attributes only
    through h(), and nothing in h()'s lists that runs or loads anything."""
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]*)"', html).group(1)
    assert "require-trusted-types-for 'script'" in csp and "trusted-types 'none'" in csp, csp
    # Images only from inside the page (the logo, the tab icon): nothing is fetched.
    rules = {r.split()[0]: " ".join(r.split()[1:]) for r in csp.split(";") if r.strip()}
    assert rules.get("default-src") == "'none'" and rules.get("img-src") == "data:", csp
    for link in re.findall(r"<link [^>]*>", html):
        assert re.search(r'href="data:image/svg\+xml;base64,[A-Za-z0-9+/=]+"', link), f"{what}: {link[:80]}"
    assert html.count("<script>") == 1, f"{what}: one script block, one hash"
    script = re.search(r"<script>(.*?)</script>\n</body>", html, re.S).group(1)
    code = re.sub(r"/\*.*?\*/", "", script, flags=re.S)
    code = re.sub(r"(?m)^\s*//.*$", "", code)
    for sink in HTML_SINKS:
        assert not re.search(sink, code), f"the {what} script uses {sink}"
    helper = re.search(r"\nfunction h\(.*?\n}\n", code, re.S)
    assert helper, "the helper h() is gone"
    rest = code[:helper.start()] + code[helper.end():]
    for call in ("createElement", "setAttribute", "setAttributeNS", "createElementNS"):
        assert call not in rest, f"{what}: {call} belongs to the helper h() only"
    for name in ("ATTRS", "PROPS"):
        listed = re.findall(r"'([^']*)'", re.search(rf"var {name} = \[(.*?)\];", code, re.S).group(1))
        risky = [a for a in listed if a.startswith("on") or a in
                 ("style", "src", "srcdoc", "srcset", "action", "formaction", "innerHTML", "outerHTML", "data", "xlink:href")]
        assert not risky, f"h() of the {what} may set {risky}"


def t_level_from_an_unreadable_one_is_set(e):
    """A level that cannot be read before a check is not "raised" or
    "lowered" from: the history says the level was set, and a change from
    "?" written before is read the same way."""
    e.check()
    path = os.path.join(e.state, "findings.json")
    with open(path, encoding="utf-8") as fh:
        store = json.load(fh)
    key = "T:NIXPKGS-2026-0001:foo"
    f = store["findings"][key]
    word = {"watch": "medium", "info": "low"}.get(f["level"], f["level"])
    f["level"] = None
    f["events"].append({"at": f["first_seen"], "text": "level raised: ? → high"})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(store, fh)
    e.check()
    with open(path, encoding="utf-8") as fh:
        texts = [x["text"] for x in json.load(fh)["findings"][key]["events"]]
    assert texts[-2:] == ["level set: high", f"level set: {word}"], texts
    assert not any("?" in t for t in texts), texts


def report_path(e, *args):
    """The path `seqnix html` prints, after its label."""
    out = e.run("html", *args).stdout
    m = re.search(r"^HTML report: (/\S+)$", out, re.M)
    assert m, out
    return m.group(1)


def t_html_says_what_the_path_is_and_how_to_open_it(e):
    # Run after a check, the bare path stood under its last line and said
    # neither what it was nor how to open it.
    e.check()
    out = e.run("html").stdout
    assert out.splitlines() == ["", "HTML report: " + os.path.join(e.state, "report.html"),
                                "  open it in the default browser: seqnix html --open"], out


def t_report_script_has_no_html_sinks(e):
    e.check()
    e.run("html")
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        check_page_script(fh.read(), "report")
    e.run("settings")
    with open(os.path.join(e.state, "settings.html"), encoding="utf-8") as fh:
        check_page_script(fh.read(), "settings page")


def t_a_check_says_what_it_cost(e):
    """Every check keeps what it cost (time, CPU, its memory peak, disk
    written) in the status, and `seqnix status` shows it: a regression is
    seen on every machine, not only in a measurement."""
    e.check()
    cost = e.status()["cost"]
    assert {"wall_s", "cpu_s", "children_cpu_s", "peak_mb", "written_mb"} <= set(cost), cost
    assert cost["peak_mb"] > 1 and cost["wall_s"] >= 0, cost
    out = e.run("status").stdout
    assert "  last check took " in out and "memory peak" in out, out


def t_epss_threshold_is_the_users_choice(e):
    """An affected version notifies from the EPSS score the settings choose,
    in per cent (10 by default): a score of 0.05 is high with 4%, not with the
    default."""
    e.issues = [issue(51, "CVE-2026-0051", "bar", ["<2.0"], "1.0")]
    e.issues[0]["suggestions"][0]["metrics"][0]["vector_string"] = "CVSS:3.1/AV:L/AC:L"
    e.write()
    rows = [f"#model_version:v1,score_date:{stamp()}", "cve,epss,percentile", "CVE-2026-0051,0.05000,0.92000"]
    with gzip.open(os.path.join(e.fx, "epss.csv.gz"), "wt") as f:
        f.write("\n".join(rows) + "\n")
    e.check()
    assert e.find("bar")["level"] != "high", e.find("bar")
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "epss_threshold_percent": 4})
    e.check()
    assert e.find("bar")["level"] == "high", e.find("bar")
    assert e.status()["epss_threshold"] == 0.04, e.status().get("epss_threshold")
    # The setting is in per cent and says so: the older name, a share of one,
    # is no silent 0.04 per cent but an error that names the new one.
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "epss_threshold": 0.04})
    e.check()
    detail = e.status()["sources"]["settings"]
    assert detail["ok"] is False and "epss_threshold_percent" in json.dumps(detail), detail
    for bad in (0.05, 60, "4"):
        e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "epss_threshold_percent": bad})
        e.check()
        assert e.status()["sources"]["settings"]["ok"] is False, bad


def t_programs_that_read_strangers_input_weigh_alike(e):
    """A browser on Firefox's engine weighs what Firefox does, a KDE program
    that opens files what a GNOME one does, a web server what openssh does:
    the package lists (matching.rs FRONTLINE, EXPOSED) follow their written
    criteria, not one desktop."""
    e.inventory += ["librewolf-140.0", "okular-25.08", "nginx-1.29.0"]
    e.put("pkg-nixos-26.05.json", {"version": 2, "packages": dict(
        {a: {"name": n} for a, n in INDEX.items()},
        librewolf={"name": "librewolf-140.0"}, okular={"name": "okular-25.08"}, nginx={"name": "nginx-1.29.0"})})
    e.issues = [issue(41, "CVE-2026-0041", "librewolf", ["<141"], "140.0"),
                issue(42, "CVE-2026-0042", "okular", ["<25.09"], "25.08"),
                issue(43, "CVE-2026-0043", "nginx", ["<1.29.1"], "1.29.0")]
    for i in e.issues[1:2]:
        # No network vector: the front line alone decides.
        i["suggestions"][0]["metrics"][0]["vector_string"] = "CVSS:3.1/AV:L/AC:L"
    e.write()
    e.check()
    # CVSS 9.8 over the network in a program that strangers reach: high.
    assert e.find("librewolf")["level"] == "high", e.find("librewolf")
    assert e.find("nginx")["level"] == "high", e.find("nginx")
    # A program that opens files someone sent: medium, not low.
    assert e.find("okular")["level"] == "watch", e.find("okular")


def t_website_page_holds_nothing_of_this_computer(e):
    """`settings --web` makes the page the project's website publishes: the
    same bytes whoever builds it, wherever, whenever, and nothing of the
    computer in it, however much there is to leak (settings with a lock
    file, state, a home, a time zone)."""
    plain = e.run("settings", "--web", extra={"TZ": "UTC"})
    assert plain.returncode == 0, plain.stderr
    e.check()
    lock = os.path.join(e.root, "ZZMARK-flake.lock")
    with open(lock, "w") as f:
        json.dump({"version": 7, "root": "root", "nodes": {"root": {"inputs": {"ZZMARKINPUT": "n"}},
                                                           "n": {"original": {"type": "github", "owner": "NixOS", "repo": "nixpkgs", "ref": "nixos-26.05"}}}}, f)
    e.put("config.json", {"channels": {"zzmark": "nixos-26.05"}, "lock_file": lock, "lock_inputs": {"zzmark": "ZZMARKINPUT"},
                          "hints": {"update": "ZZMARK update"}})
    rich = e.run("settings", "--web", extra={"TZ": "Pacific/Kiritimati", "HOME": e.root, "SEQNIX_TEST_NOW": stamp(-400)})
    assert rich.returncode == 0, rich.stderr
    assert rich.stdout == plain.stdout, "the website's page depends on where and when it was made"
    page = rich.stdout
    for leak in ("ZZMARK", "zzmark", e.root, e.state):
        assert leak not in page, f"the website's page holds {leak}"
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', page, re.S).group(1))
    assert data["web"] is True and data["settings"] == {} and data["lock"] == {"state": ""}, data
    assert sorted(data) == sorted(["web", "version", "target", "source", "settings", "dropped", "key_file_state", "lock",
                                   "detected", "providers", "patterns", "samples", "defaults", "lock_channel_cases"]), sorted(data)
    check_page_script(page, "website's settings page")
    # It prints, so it cannot also open a browser.
    both = e.run("settings", "--web", "--open")
    assert both.returncode == 2 and not both.stdout, both


def settings_data(e, **extra):
    r = e.run("settings", extra=extra)
    assert r.returncode == 0, r.stdout + r.stderr
    path = os.path.join(e.state, "settings.html")
    assert r.stdout.strip() == path, r.stdout
    assert oct(os.stat(path).st_mode & 0o777) == "0o600", "the page shows the settings: only its owner reads it"
    with open(path, encoding="utf-8") as fh:
        html = fh.read()
    return html, json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))


def t_settings_page_starts_from_the_settings_in_effect(e):
    key = os.path.join(e.root, "classifier.key")
    with open(key, "w") as f:
        f.write("SECRET-KEY-0123456789")
    os.chmod(key, 0o600)
    e.put("config.json", {"channels": {"stable": "nixos-26.05", "in": "nixos-unstable"},
                          "hints": {"update": "run ${x} \"now\"", "kernel": "update the kernel to a fixed version and reboot"},
                          "classifier": {"provider": "gemini", "key_file": key, "threshold": 0.8}})
    html, d = settings_data(e)
    assert "SECRET-KEY" not in html, "the key file is never read for the page"
    assert d["source"]["state"] == "file" and d["source"]["path"].endswith("config.json"), d["source"]
    assert d["settings"]["channels"] == {"stable": "nixos-26.05", "in": "nixos-unstable"}, d["settings"]
    assert d["settings"]["hints"]["update"] == 'run ${x} "now"' and d["settings"]["classifier"]["threshold"] == 0.8, d["settings"]
    assert d["key_file_state"] == "found, only you can read it", d["key_file_state"]
    os.chmod(key, 0o644)
    _, d = settings_data(e)
    assert "other users can read it" in d["key_file_state"], d["key_file_state"]
    # The patterns are anchored and valid, and the samples come with the page.
    for name, pattern in d["patterns"].items():
        assert pattern.startswith("^") and pattern.endswith("$"), name
        re.compile(pattern)
    assert len(d["samples"]) >= 30 and all(x["settings"] is not None for x in d["samples"]), "every sample is valid JSON"
    # Broken settings: the page is still built, says why, and keeps what it could read.
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "classifier": {"provider": "gemini", "key_file": key,
                                                                                 "threshold": 0.3, "max_per_run": 5}})
    _, d = settings_data(e)
    assert d["source"]["state"] == "broken" and "classifier.threshold" in d["source"]["error"], d["source"]
    assert d["settings"]["channels"] == {"stable": "nixos-26.05"}, "what could be read is kept"
    assert d["settings"]["classifier"]["max_per_run"] == 5 and "no_option" not in d, d["settings"]
    e.put("config.json", {"classifier": {"provider": "gemini", "key_file": key, "max_per_run": 5000}})
    _, d = settings_data(e)
    # A number out of range reaches the page, which names it; text is dropped.
    assert d["settings"]["classifier"]["max_per_run"] == 5000 and d["dropped"] == [], d
    e.put("config.json", {"classifier": {"provider": "gemini", "key_file": key, "max_per_run": "50"}})
    _, d = settings_data(e)
    assert "max_per_run" not in d["settings"]["classifier"] and d["dropped"] == ["classifier.max_per_run"], d
    e.put("config.json", {"channels": {"stable": 5, "ok": "nixos-26.05"}, "extra": 1, "classifier": {"provider": "gemini", "key_file": key, "temp": 2}})
    _, d = settings_data(e)
    assert d["dropped"] == ["channels.stable", "extra", "classifier.temp"], f"what is not understood is named: {d['dropped']}"
    # A key file that cannot be read without hanging: the page only looks at it.
    os.unlink(key)
    os.mkfifo(key)
    e.put("config.json", {"classifier": {"provider": "gemini", "key_file": key}})
    _, d = settings_data(e)
    assert d["key_file_state"] == "this is not a file", d["key_file_state"]
    # The lock file: its own inputs through the root node, never by node
    # name (the system's nixpkgs is nixpkgs_2 here), with branch and day.
    lock = os.path.join(e.root, "flake.lock")
    with open(lock, "w") as f:
        json.dump({"version": 7, "root": "root", "nodes": {
            "root": {"inputs": {"nixpkgs": "nixpkgs_2", "tools": "tools"}},
            "tools": {"inputs": {"nixpkgs": "nixpkgs"}, "original": {"type": "github", "owner": "x", "repo": "tools"}},
            "nixpkgs": {"original": {"type": "github", "owner": "NixOS", "repo": "nixpkgs", "ref": "nixos-25.11"}},
            "nixpkgs_2": {"original": {"type": "github", "owner": "NixOS", "repo": "nixpkgs", "ref": "nixos-26.05"},
                          "locked": {"rev": "0" * 40, "lastModified": 1763380800}}}}, f)
    e.put("config.json", {"lock_file": lock, "lock_inputs": {"stable": "nixpkgs"}})
    _, d = settings_data(e)
    assert d["lock"] == {"state": "read", "more": 0, "inputs": [
        {"name": "nixpkgs", "channel": True, "nixpkgs": True, "ref": "nixos-26.05", "date": "2025-11-17"},
        {"name": "tools", "channel": False, "nixpkgs": False, "ref": "", "date": ""}]}, d["lock"]
    with open(lock, "w") as f:
        f.write("{not json")
    _, d = settings_data(e)
    assert d["lock"] == {"state": "unreadable"}, d["lock"]
    # A pipe is never opened (the page would hang), a missing file is said so.
    os.unlink(lock)
    os.mkfifo(lock)
    _, d = settings_data(e)
    assert d["lock"] == {"state": "missing"}, d["lock"]
    os.unlink(lock)
    _, d = settings_data(e)
    assert d["lock"] == {"state": "missing"}, d["lock"]
    # No settings at all: the channel comes from the running system.
    env = {"SEQNIX_CONFIG": "", "SEQNIX_TEST_NIXOS_VERSION": "26.05.20261101.abcdef0"}
    r = e.check(extra=env)
    assert r.returncode == 0, r.stderr
    _, d = settings_data(e, **env)
    assert d["source"]["state"] == "none" and "nixos-26.05" in d["detected"], (d["source"], d["detected"])


def cve_record(cve, entries, updated=-10):
    """A CVE record as the CVE Program's API serves it."""
    return {"dataType": "CVE_RECORD", "cveMetadata": {"cveId": cve, "state": "PUBLISHED", "dateUpdated": stamp(updated)},
            "containers": {"cna": {"affected": entries}}}


UPSTREAM_BAZ = {"vendor": "Example", "product": "baz", "packageName": "baz", "collectionURL": "https://example.org/baz.git",
                "defaultStatus": "unaffected",
                "versions": [{"status": "affected", "version": "1.10.0", "lessThan": "1.60.2", "versionType": "semver"}]}
DISTRO_BAZ = {"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 10", "packageName": "baz", "defaultStatus": "affected",
              "versions": [{"status": "unaffected", "version": "0:1.54.4-3.el10_1", "lessThan": "*", "versionType": "rpm"}]}


def baz_world(e, version="1.60.3", entries=None):
    """The tracker knows CVE-2026-0004 for baz without any range, as it does
    for records a distribution wrote first; the record names the range."""
    e.issues.append(issue(4, "CVE-2026-0004", "baz", [], version))
    e.inventory.append(f"baz-{version}")
    e.write()
    if entries is not None:
        e.put("cve-CVE-2026-0004.json", cve_record("CVE-2026-0004", entries))


def records_copy(e):
    with open(os.path.join(e.state, "cverecords.json"), encoding="utf-8") as fh:
        return json.load(fh)


def nvd_rec(cve, product, version="*", update="*", end_excl=None, end_incl=None, start=None, ago=10):
    """One NVD 2.0 record with one CPE of `product`."""
    m = {"vulnerable": True, "criteria": f"cpe:2.3:a:vendor:{product}:{version}:{update}:*:*:*:*:*:*"}
    for k, v in (("versionEndExcluding", end_excl), ("versionEndIncluding", end_incl), ("versionStartIncluding", start)):
        if v is not None:
            m[k] = v
    return {"cve": {"id": cve, "lastModified": stamp(-ago).rstrip("Z") + ".000",
                    "configurations": [{"nodes": [{"cpeMatch": [m]}]}]}}


def nvd_merge(first, *more):
    """One record whose CPEs are those of all the records given."""
    matches = first["cve"]["configurations"][0]["nodes"][0]["cpeMatch"]
    for r in more:
        matches += r["cve"]["configurations"][0]["nodes"][0]["cpeMatch"]
    return first


def nvd_world(e, records):
    """The NVD as the name-match scan fetches it (a feed per year and the
    changes feed), with `records` in this year's feed, and one derivation
    for the scan to read. `check --name-match now` then makes the copy."""
    year = NOW.year
    for y in range(2002, year + 1):
        recs = [nvd_rec(f"CVE-{y}-0999", "nothing-installed", end_excl="1.0", ago=40)]
        if y == year:
            recs += records
        e.put(f"nvd-nvdcve-2.0-{y}.json.gz", {"totalResults": len(recs), "vulnerabilities": recs})
    changes = [nvd_rec(f"CVE-{year}-0998", "nothing-installed", end_excl="1.0", ago=8),
               nvd_rec(f"CVE-{year}-0997", "nothing-installed", end_excl="1.0", ago=0)]
    e.put("nvd-nvdcve-2.0-modified.json.gz", {"totalResults": len(changes), "vulnerabilities": changes})
    drvs = os.path.join(e.root, "drvs")
    os.makedirs(drvs, exist_ok=True)
    with open(os.path.join(drvs, "a-foo-1.2.0.drv"), "w") as fh:
        fh.write('Derive([("out","/nix/store/a-foo-1.2.0","","")],[],[],"x","/b",[],[("name","foo-1.2.0"),("patches","")])')
    return {"SEQNIX_TEST_DERIVATIONS": drvs}


def nvd_installed(e, pkgs):
    """Packages installed and known to the index: (attr, name-version)."""
    e.inventory += [nv for _, nv in pkgs]
    index = dict(INDEX)
    index.update({a: nv for a, nv in pkgs})
    e.put("pkg-nixos-26.05.json", {"version": 2, "packages": {a: {"name": n} for a, n in index.items()}})
    e.write()


def t_nvd_only_raises_what_the_tracker_left_open(e):
    # baz: the tracker gives no range, NVD says before 2.0 and it is in KEV:
    # affected by NVD's range, so critical. qux: NVD says before 2.0, the
    # installed 3.0 is past it, but NVD never lowers: still unclear, and
    # what NVD lists is shown to compare with. snap: a snapshot version is
    # no release number, NVD's bound does not cover it.
    nvd_installed(e, [("baz", "baz-1.5"), ("qux", "qux-3.0"), ("snap", "snap-0-unstable-2025-01-01"), ("embedder", "embedder-38.2"), ("wide", "wide-1.10")])
    e.issues += [issue(6, "CVE-2026-0006", "baz", [], "1.5"), issue(7, "CVE-2026-0007", "qux", [], "3.0"),
                 issue(9, "CVE-2026-0009", "snap", [], "0-unstable-2025-01-01"), issue(12, "CVE-2026-0012", "embedder", [], "38.2"), issue(13, "CVE-2026-0013", "wide", [], "1.10")]
    # embedder: the tracker names the engine it embeds as the product; the
    # engine's range in NVD says nothing about embedder's own version.
    next(i for i in e.issues if i["code"] == "NIXPKGS-2026-0012")["suggestions"][0]["affected_products"] = [
        {"name": "chrome", "version_constraints": [], "cpes": []}]
    e.kev.append(kev_entry("CVE-2026-0006", "Example", "Baz", "Example Baz Vulnerability", added=0))
    env = nvd_world(e, [nvd_rec("CVE-2026-0006", "baz", end_excl="2.0"), nvd_rec("CVE-2026-0007", "qux", end_excl="2.0"),
                        nvd_rec("CVE-2026-0009", "snap", end_excl="2.0"),
                        nvd_merge(nvd_rec("CVE-2026-0012", "chrome", end_excl="140.0"), nvd_rec("CVE-2026-0012", "embedder", end_excl="38.1")),
                        nvd_rec("CVE-2026-0013", "wide", end_excl="1.10.0")])
    e.write()
    r = e.run("check", "--name-match", "now", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    st = e.status()["sources"]
    assert st.get("NVD ranges", {}).get("ok") is True, st.get("NVD ranges")
    baz = e.find("baz")
    assert baz["level"] == "critical" and baz["confidence"] == "nvd-range", (baz["level"], baz["confidence"])
    assert baz["installed"][0]["verdict"] == "affected" and baz["cves"][0].get("nvd") is True, baz
    assert "  Version checked against NVD: CVE-2026-0006" in e.run("show", baz["id"]).stdout
    qux = e.find("qux")
    assert qux["confidence"] == "version-unknown" and qux["installed"][0]["verdict"] == "unknown", "NVD never lowers"
    assert "  NVD lists as affected: qux before 2.0 (CVE-2026-0007)" in e.run("show", qux["id"]).stdout
    snap = e.find("snap")
    assert snap["confidence"] == "version-unknown", "a snapshot is not covered by a release bound"
    assert e.find("embedder")["confidence"] == "version-unknown", "an embedded engine's range does not judge the embedder"
    assert e.find("wide")["confidence"] == "version-unknown", "1.10 is 1.10.0, the version before which it is affected"
    # The copy is gone (a cleared cache): the ranges kept from the last good
    # reading hold, and the row says so. Nothing falls back.
    shutil.rmtree(os.path.join(e.root, "cache", "nvd"))
    e.check()
    assert e.find("baz")["level"] == "critical", "a copy that is gone is no reason to lower"
    row = e.status()["sources"]["NVD ranges"]
    assert row["ok"] is False and "kept on" in row["error"], row
    assert e.status().get("last_success"), "the NVD ranges never make a check incomplete"

def t_nvd_ranges_are_read_again_only_when_the_copy_or_the_cves_changed(e):
    """The ranges kept from a good reading of the NVD copy are that reading
    while the copy's files and the CVEs asked about stay the same: the copy
    is not read and the kept file not written at every check. A new tracker
    CVE, or a scan that changed the copy, is read again."""
    nvd_installed(e, [("baz", "baz-1.5"), ("qux", "qux-1.5")])
    e.issues.append(issue(6, "CVE-2026-0006", "baz", [], "1.5"))
    e.kev.append(kev_entry("CVE-2026-0006", "Example", "Baz", "Example Baz Vulnerability", added=0))
    env = nvd_world(e, [nvd_rec("CVE-2026-0006", "baz", end_excl="2.0"), nvd_rec("CVE-2026-0007", "qux", end_excl="2.0")])
    e.write()
    assert e.run("check", "--name-match", "now", "--quiet", extra=env).returncode == 0
    assert e.find("baz")["confidence"] == "nvd-range"
    kept = os.path.join(e.state, "nvdranges.txt")
    before = os.stat(kept).st_mtime_ns
    e.check(extra=env)
    assert e.status()["sources"]["NVD ranges"]["ok"], e.status()["sources"]["NVD ranges"]
    assert os.stat(kept).st_mtime_ns == before, "nothing changed: the kept ranges are that reading"
    assert e.find("baz")["confidence"] == "nvd-range"
    # A CVE the tracker names now: read again, and its range counts.
    e.issues.append(issue(7, "CVE-2026-0007", "qux", [], "1.5"))
    e.write()
    e.check(extra=env)
    assert e.find("qux")["confidence"] == "nvd-range", e.find("qux")["confidence"]
    assert os.stat(kept).st_mtime_ns != before
    # A scan brings a newer record of baz: its range no longer covers 1.5.
    year = NOW.year
    changes = [nvd_rec(f"CVE-{year}-0998", "nothing-installed", end_excl="1.0", ago=8),
               nvd_rec(f"CVE-{year}-0997", "nothing-installed", end_excl="1.0", ago=0),
               nvd_rec("CVE-2026-0006", "baz", end_excl="1.0", ago=0)]
    e.put("nvd-nvdcve-2.0-modified.json.gz", {"totalResults": len(changes), "vulnerabilities": changes})
    assert e.run("check", "--name-match", "now", "--quiet", extra=env).returncode == 0
    assert e.find("baz")["confidence"] == "version-unknown", ("the changed copy is read", e.find("baz")["confidence"])



def t_nvd_raises_a_kev_entry_of_one_package_only_by_its_exact_name(e):
    # openssh 10.6p1 and KEV's "OpenSSH": NVD lists "10.6" with the update
    # "p1", which is nixpkgs' 10.6p1. git and KEV's "Git Plugin" (another
    # product with the word git): NVD's range for "git" says nothing about it.
    nvd_installed(e, [("git", "git-2.47.0")])
    e.kev += [kev_entry("CVE-2026-0008", "OpenBSD", "OpenSSH", "OpenSSH Example", added=0),
              kev_entry("CVE-2026-0011", "Jenkins", "Git Plugin", "Jenkins Git Plugin Example", added=0)]
    env = nvd_world(e, [nvd_rec("CVE-2026-0008", "openssh", version="10.6", update="p1"),
                        nvd_rec("CVE-2026-0011", "git", end_excl="4.0.1")])
    e.write()
    r = e.run("check", "--name-match", "now", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    fams = {f["key"]: f for f in e.findings() if f["source"] == "kev-family"}
    ssh, git = fams.get("K:CVE-2026-0008"), fams.get("K:CVE-2026-0011")
    assert ssh and git, sorted(fams)
    assert ssh["level"] == "critical" and ssh["type"] == "exploited" and ssh["confidence"] == "nvd-range", ssh
    assert ssh["installed"][0]["verdict"] == "affected"
    assert git["level"] == "high" and git["confidence"] == "manual", git
    # After an update: the edge channel holds the installed (affected)
    # 10.6p1, so updating from it does not help; main holds 10.6p2, which the
    # NVD does not cover, so that is not clear. The card says both.
    e.put("pkg-nixos-unstable.json", packages(openssh="openssh-10.6p1", git="git-2.47.0"))
    e.put("config.json", {"channels": {"main": "nixos-26.05", "edge": "nixos-unstable"}, "hints": {"update": "UPDATE-HINT"}})
    e.check()
    ssh = next(f for f in e.findings() if f["key"] == "K:CVE-2026-0008")
    rows = {ch: [r[2] for r in v["rows"]] for ch, v in ssh["fix"].items()}
    assert rows == {"main": ["newer"], "edge": ["affected"]}, rows
    out = e.run("show", ssh["id"]).stdout
    assert "no fix in edge yet, not clear in main" in e.run("list").stdout, e.run("list").stdout
    assert "In the latest edge release: openssh 10.6p1 (affected)" in out, out
    assert "NVD lists as affected: git before 4.0.1" in e.run("show", git["id"]).stdout


def nvd_on(record, *systems, operator="AND", target_sw="*"):
    """`record` with its configuration made an AND of its products and a
    choice of `systems` (CPEs that are not vulnerable), and its products'
    target software set."""
    conf = record["cve"]["configurations"][0]
    for m in conf["nodes"][0]["cpeMatch"]:
        f = m["criteria"].split(":")
        f[10] = target_sw
        m["criteria"] = ":".join(f)
    if systems:
        conf["operator"] = operator
        conf["nodes"].append({"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": False, "criteria": f"cpe:2.3:o:{s}:*:*:*:*:*:*:*:*"} for s in systems]})
    return record


def nvd_or(first, *more):
    """One record whose configurations are those of all the records given."""
    for r in more:
        first["cve"]["configurations"] += r["cve"]["configurations"]
    return first


def t_nvd_counts_a_record_only_where_it_applies(e):
    """A configuration of the NVD may name the systems its product is
    vulnerable on. The OpenSSH record of 2026 was "on Alpine Linux" (musl
    without PAM) and made a KEV entry critical on a NixOS machine. Only a
    product with no condition, or with the plain Linux kernel among its
    systems, raises; a branch about other systems alone (Windows, Android)
    is no name match either; anything else stays a lead to check."""
    nvd_installed(e, [("baz", "baz-1.5"), ("qux", "qux-1.5"), ("lin", "lin-1.5")])
    e.issues += [issue(21, "CVE-2026-0021", "baz", [], "1.5"), issue(22, "CVE-2026-0022", "qux", [], "1.5"),
                 issue(23, "CVE-2026-0023", "lin", [], "1.5")]
    e.kev += [kev_entry(c, "Example", p, f"Example {p} Vulnerability", added=0)
              for c, p in (("CVE-2026-0021", "Baz"), ("CVE-2026-0022", "Qux"), ("CVE-2026-0023", "Lin"))]
    e.kev.append(kev_entry("CVE-2026-0008", "OpenBSD", "OpenSSH", "OpenSSH Example", added=0))
    env = nvd_world(e, [
        # openssh 10.6p1 on Alpine Linux only: a distribution is not known
        # to hold here or not.
        nvd_on(nvd_rec("CVE-2026-0008", "openssh", version="10.6", update="p1"), "alpinelinux:alpine_linux"),
        # baz: before 1.0 anywhere, before 2.0 on Windows only. 1.5 is
        # covered by the Windows branch alone, never by mixing the branches.
        nvd_or(nvd_rec("CVE-2026-0021", "baz", end_excl="1.0"),
               nvd_on(nvd_rec("CVE-2026-0021", "baz", end_excl="2.0"), "microsoft:windows")),
        # qux: on Android, by the CPE's target software.
        nvd_on(nvd_rec("CVE-2026-0022", "qux", end_excl="2.0"), target_sw="android"),
        # lin: on Windows, Linux or macOS: Linux is one of them.
        nvd_on(nvd_rec("CVE-2026-0023", "lin", end_excl="2.0"), "microsoft:windows", "linux:linux_kernel", "apple:macos"),
        # foo 1.2.0 (the scan's derivation): one record on Android, one on
        # Alpine Linux.
        nvd_on(nvd_rec("CVE-2026-0031", "foo", end_excl="2.0"), target_sw="android"),
        nvd_on(nvd_rec("CVE-2026-0032", "foo", end_excl="2.0"), "alpinelinux:alpine_linux"),
    ])
    e.write()
    r = e.run("check", "--name-match", "now", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    ssh = next(f for f in e.findings() if f["key"] == "K:CVE-2026-0008")
    assert ssh["level"] == "high" and ssh["confidence"] == "manual", ("a condition proves nothing", ssh["level"], ssh["confidence"])
    assert "NVD lists as affected: openssh 10.6-p1, under conditions" in e.run("show", ssh["id"]).stdout
    baz = e.find("baz")
    assert baz["confidence"] == "version-unknown", ("only the Windows branch covers 1.5", baz["confidence"])
    assert "baz before 2.0, on other systems only" in e.run("show", baz["id"]).stdout
    assert e.find("qux")["confidence"] == "version-unknown", "Android only"
    lin = e.find("lin")
    assert lin["confidence"] == "nvd-range" and lin["level"] == "critical", (lin["confidence"], lin["level"])
    with open(os.path.join(e.state, "namematch.json"), encoding="utf-8") as fh:
        scan = fh.read()
    assert "CVE-2026-0031" not in scan, "a record about Android is no name match"
    assert "CVE-2026-0032" in scan, "a condition the scan cannot judge stays a lead"


def t_nvd_ranges_kept_without_places_raise_nothing(e):
    """Ranges kept by a build before places were kept say nothing of where
    they apply: while the NVD copy is not there (fetched again for its new
    reduction), they raise nothing, and the row says it could not look."""
    nvd_installed(e, [("baz", "baz-1.5")])
    e.issues.append(issue(6, "CVE-2026-0006", "baz", [], "1.5"))
    e.kev.append(kev_entry("CVE-2026-0006", "Example", "Baz", "Example Baz Vulnerability", added=0))
    e.write()
    os.makedirs(e.state, exist_ok=True)
    with open(os.path.join(e.state, "nvdranges.txt"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"saved": stamp(-1), "covered": stamp(-1)[:10]}) + "\n")
        fh.write(json.dumps(["CVE-2026-0006", "", None, [["baz", "<", "<2.0"]]]) + "\n")
    e.check()
    baz = e.find("baz")
    assert baz["confidence"] == "version-unknown" and baz["level"] != "critical", (baz["confidence"], baz["level"])
    row = e.status()["sources"]["NVD ranges"]
    assert row["ok"] is False, row


def t_nvd_copy_of_another_reduction_is_fetched_at_once(e):
    """A copy made by a reduction other than this build's (a field it did
    not keep, such as where a record applies) is downloaded again at the
    next check, not when the scan is next due days later: until then the
    ranges cannot raise anything. Meanwhile the check is catching up, not
    failing."""
    env = nvd_world(e, [nvd_rec("CVE-2026-0006", "baz", end_excl="2.0")])
    e.write()
    assert e.run("check", "--name-match", "now", "--quiet", extra=env).returncode == 0
    state_file = os.path.join(e.root, "cache", "nvd", "state.json")
    with open(state_file, encoding="utf-8") as fh:
        st = json.load(fh)
    current = st["reduction"]
    st["reduction"] = current - 1
    with open(state_file, "w", encoding="utf-8") as fh:
        json.dump(st, fh)
    r = e.run("check", "--name-match", "auto", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    with open(state_file, encoding="utf-8") as fh:
        assert json.load(fh)["reduction"] == current, "the scan was due at once and fetched the copy again"


def t_long_record_run_says_how_far_it_is(e):
    # 150 records in a row once printed nothing for minutes, and the check
    # was taken for hung and stopped by hand. Records are asked for by the
    # tracker copy only, so packages nobody has installed are enough.
    for n in range(30):
        e.issues.append(issue(100 + n, f"CVE-2026-{5000 + n}", f"nobody-{n}", [], "1.0"))
    e.write()
    out = e.run("check", "--name-match", "skip").stdout
    assert "  CVE records: asking for 30 records" in out and "  CVE records: 25 of 30 asked" in out, out
    assert len(records_copy(e)["records"]) == 30
    os.unlink(os.path.join(e.state, "cverecords.json"))  # the timer's run: the same 30, silent
    quiet = e.run("check", "--name-match", "skip", "--quiet").stdout
    assert "CVE records:" not in quiet, quiet
    # On a terminal: a bar redrawn in place after each request, gone when
    # done, instead of the lines.
    os.unlink(os.path.join(e.state, "cverecords.json"))
    tty = e.run_tty("check", "--name-match", "skip")
    bar = "  CVE records      ["
    assert "asking for 30 records" in tty and tty.count(bar) == 30, repr(tty[-2000:])
    # One line: the step says what it asks for, then the bar takes its place.
    assert "  CVE records      asking for 30 records\u2026" in tty and "CVE records: asking" not in tty, repr(tty[-2000:])
    assert "] 29 of 30" in tty and "25 of 30 asked" not in tty, repr(tty[-2000:])
    shown = screen(tty)
    assert not [l for l in shown if bar in l], shown


def screen(raw):
    """What a terminal shows after `raw`: text, new lines, carriage returns,
    cursor up (ESC [ n A), clear below (ESC [ J) and clear line (ESC [ 2K);
    colours are dropped."""
    lines, row, col = [""], 0, 0
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == "\x1b":
            m = re.match(r"\x1b\[(\d*)([A-Za-z])", raw[i:])
            assert m, repr(raw[i:i + 20])
            n, op = int(m.group(1) or "1"), m.group(2)
            if op == "A":
                row = max(0, row - n)
            elif op == "J":
                lines[row] = lines[row][:col]
                del lines[row + 1:]
            elif op == "K" and n == 2:
                lines[row] = ""
            i += len(m.group(0))
            continue
        if c == "\n":
            row += 1
            col = 0
            if row == len(lines):
                lines.append("")
        elif c == "\r":
            col = 0
        else:
            line = lines[row].ljust(col)
            lines[row] = line[:col] + c + line[col + 1:]
            col += 1
        i += 1
    return [l.rstrip() for l in lines]


def t_terminal_shows_what_each_step_is_doing(e):
    # A check printed a source's row only when it was done: for a minute
    # nothing said which step was running. On a terminal each step draws a
    # line below the rows while it runs, and its row takes its place.
    tty = e.run_tty("check", "--name-match", "skip")
    for doing in ("  system           reading the installed packages\u2026",
                  # The first run fills the window: how many of its days
                  # are read, since its number of pages is known only at its
                  # bottom.
                  "  nixpkgs tracker  [" + "." * 30 + "] 0 of 90 days, page 1",
                  "  KEV              downloading the list\u2026",
                  "  EPSS             downloading the scores\u2026",
                  "  channel index    reading the package lists\u2026",
                  "  kernel           reading the kernel records\u2026"):
        assert doing in tty, (doing, repr(tty[:3000]))
    # The kernel records as a bar: the record asked for among KEV's
    # kernel entries.
    assert re.search(r"  kernel           reading records \[[#.]{30}\] [1-9]\d* of [1-9]\d*", tty), repr(tty[:3000])
    shown = screen(tty)
    assert not [l for l in shown if l.endswith("\u2026")], shown
    rows = [l.split()[0] for l in shown if re.match(r"  \S.{15} (ok|FAILED) ", l)]
    # Each row once in the log of the check (and once more in the status
    # after it, which shows the rows when one failed).
    assert rows[:2] == ["system", "nixpkgs"] and rows.count("KEV") == 2, (rows, shown)
    # Not on a terminal: none of it, the output is what it was.
    out = e.run("check", "--name-match", "skip").stdout
    assert "reading the installed packages" not in out and "\x1b" not in out, out
    # The name-match scan says where it is, and the size of the first
    # download, which only the first one has.
    nvd_installed(e, [("baz", "baz-1.5")])
    env = nvd_world(e, [nvd_rec("CVE-2026-0006", "baz", end_excl="2.0")])
    e.write()
    tty = e.run_tty("check", "--name-match", "now", extra=env)
    year = int(day()[:4])
    for doing in ("  name match (NVD) starting, a few hundred MB to download\u2026",
                  "  name match (NVD) reading the current system, a few hundred MB in all\u2026",
                  "  name match (NVD) matching names, a few hundred MB in all\u2026"):
        assert doing in tty, (doing, repr(tty[:4000]))
    # The years as a bar: the year being downloaded among all of them.
    years = year - 2002 + 1
    assert re.search(r"  name match \(NVD\) downloading \[[#.]{30}\] %d of %d years" % (years, years), tty), repr(tty[:4000])
    assert not [l for l in screen(tty) if l.endswith("\u2026")], screen(tty)
    tty = e.run_tty("check", "--name-match", "now", extra=env)
    assert "  name match (NVD) starting\u2026" in tty and "hundred MB" not in tty, repr(tty[:4000])
    out = e.run("check", "--name-match", "now", extra=env).stdout
    assert "  name match (NVD): running\u2026" in out and "\x1b" not in out, out
    # After a system update nix-store is asked again which programs use
    # each finding, half a minute after the last row with nothing drawn.
    users = users_world(e)
    put_users(e, {("foo-1.2.0", 1): ["prog-a"], ("foo-1.2.1", 2): ["prog-b"]})
    tty = e.run_tty("check", "--name-match", "skip", extra=users)
    assert re.search(r"  used by          \[[#.]{30}\] \d+ of \d+ findings", tty), repr(tty[-3000:])
    assert not [l for l in screen(tty) if l.endswith(" findings")], screen(tty)
    tty = e.run_tty("check", "--name-match", "skip", extra=users)
    assert "used by" not in tty, "nothing to ask, nothing drawn"


def t_cve_record_resolves_what_the_tracker_could_not(e):
    # Only a distribution's entry: its build numbers say nothing, still unknown.
    baz_world(e, entries=[DISTRO_BAZ])
    e.check()
    baz = e.find("baz")
    assert baz["state"] == "open" and baz["confidence"] == "version-unknown", baz
    assert e.status()["sources"]["CVE records"]["ok"] is True, e.status()["sources"].get("CVE records")
    # The project adds its own range: the installed 1.60.3 is past it.
    e.put("cve-CVE-2026-0004.json", cve_record("CVE-2026-0004", [DISTRO_BAZ, UPSTREAM_BAZ]))
    os.unlink(os.path.join(e.state, "cverecords.json"))  # asked again only after a week otherwise
    e.check()
    baz = e.find("baz")
    assert baz["state"] == "resolved", baz
    assert "CVE record says" in baz["events"][-1]["text"], baz["events"]
    assert e.status().get("last_success"), "the run is a full check"
    # An older installed version inside the range: affected by the record.
    e2 = Env()
    try:
        baz_world(e2, version="1.50.0", entries=[UPSTREAM_BAZ])
        e2.check()
        baz = e2.find("baz")
        assert baz["confidence"] == "record-range" and baz["installed"][0]["verdict"] == "affected", baz
        assert baz["cves"][0].get("record"), "the card can say which record decided"
    finally:
        e2.close()


def t_cve_record_never_lowers_the_tracker_and_examples_stay_unknown(e):
    # The tracker says foo 1.2.0 is affected; a record that says otherwise
    # does not lower it (the tracker's own constraints come from a record too).
    e.issues[0]["suggestions"][0]["affected_products"][0]["version_constraints"] = []
    e.issues[0]["suggestions"][0]["packages"]["foo"]["branches"]["release-26.05"]["status"] = "affected"
    e.write()
    e.put("cve-CVE-2026-0001.json", cve_record("CVE-2026-0001", [
        {"vendor": "Example", "product": "foo", "defaultStatus": "unaffected",
         "versions": [{"status": "affected", "version": "0", "lessThan": "1.0"}]}]))
    e.check()
    assert e.find("foo")["level"] == "critical", "the tracker's own verdict for this version stands"
    # Single named versions are examples: other versions stay unknown.
    baz_world(e, entries=[{"vendor": "Example", "product": "baz", "defaultStatus": "unaffected",
                           "versions": [{"status": "affected", "version": "1.59.0"}]}])
    e.check()
    baz = e.find("baz")
    assert baz["state"] == "open" and baz["confidence"] == "version-unknown", baz


def t_cve_record_for_other_systems_says_nothing_here(e):
    """A CNA's entry that names only systems other than Linux in its
    `platforms` (kubectl's `cp` on Windows, a macOS build of VeraCrypt) is
    about those systems: it neither raises nor lowers a version here. With
    Linux among its platforms it counts as before."""
    windows = {"vendor": "Example", "product": "baz", "platforms": ["Windows"], "defaultStatus": "unaffected",
               "versions": [{"status": "affected", "version": "1.10.0", "lessThan": "1.60.2", "versionType": "semver"}]}
    baz_world(e, version="1.50.0", entries=[windows])
    e.check()
    baz = e.find("baz")
    assert baz["confidence"] == "version-unknown" and baz["installed"][0]["verdict"] == "unknown", baz
    e.put("cve-CVE-2026-0004.json", cve_record("CVE-2026-0004", [dict(windows, platforms=["Windows", "Linux"])]))
    os.unlink(os.path.join(e.state, "cverecords.json"))
    e.check()
    baz = e.find("baz")
    assert baz["confidence"] == "record-range" and baz["installed"][0]["verdict"] == "affected", baz


def t_cve_record_requests_do_not_depend_on_what_is_installed(e):
    baz_world(e, entries=[UPSTREAM_BAZ])
    e.check()
    one = sorted(records_copy(e)["records"])
    e2 = Env()
    try:
        baz_world(e2, entries=[UPSTREAM_BAZ])
        e2.inventory = [x for x in e2.inventory if not x.startswith(("baz-", "foo-", "bar-"))]
        e2.write()
        e2.check()
        two = sorted(records_copy(e2)["records"])
    finally:
        e2.close()
    assert one == two and "CVE-2026-0004" in one, f"the same records are asked for whatever is installed: {one} {two}"
    assert "CVE-2026-0001" not in one, "a record whose range the tracker gives is not asked for"


def t_damaged_record_copy_closes_and_reopens_nothing(e):
    baz_world(e, version="1.50.0", entries=[UPSTREAM_BAZ])
    # A name match of a CVE the tracker judges: it must not stand in for the
    # tracker in a run that does not judge the tracker.
    name_match_world(e, [("namematch.json", 1, NM_HIT)])
    e.issues.append(issue(5, "CVE-2026-0005", "bar", ["<2.0"], "1.0"))
    e.write()
    e.check()
    assert e.find("baz")["installed"][0]["verdict"] == "affected"
    before = "2000-01-01T00:00:00Z"  # marks the last full check, whatever the clock says
    st = e.status()
    st["last_success"] = before
    with open(os.path.join(e.state, "status.json"), "w") as fh:
        json.dump(st, fh)
    damage = lambda: open(os.path.join(e.state, "cverecords.json"), "w").write("{oops")
    # Damaged, and the service cannot be asked: nothing of the tracker is judged.
    damage()
    fixture = os.path.join(e.fx, "cve-CVE-2026-0004.json")
    os.rename(fixture, fixture + ".off")
    os.makedirs(fixture)  # reading it fails: the service is down
    e.check()
    st = e.status()
    assert st["sources"]["CVE records"]["ok"] is False, st["sources"]["CVE records"]
    assert st["last_success"] == before, f"a run that judged nothing of the tracker is no full check: {st['sources']['CVE records']} {records_copy(e)}"
    assert all(f["state"] == "open" for f in e.findings() if f["source"] == "tracker"), "nothing closes on a damaged copy"
    assert not [f for f in e.findings() if f["key"] == NM_KEY], "no name match stands in for the tracker"
    assert records_copy(e).get("rebuild") is True, records_copy(e)
    # The service is back: the copy is fetched again whole, the tracker judged.
    os.rmdir(fixture)
    os.rename(fixture + ".off", fixture)
    e.check()
    assert "rebuild" not in records_copy(e), records_copy(e)
    assert e.status()["last_success"] != before, "rebuilt whole: a full check again"
    assert e.find("baz")["installed"][0]["verdict"] == "affected"
    # Damaged with the service up: rebuilt whole in the same run, nothing lost.
    damage()
    e.check()
    assert e.status()["sources"]["CVE records"]["ok"] is True, e.status()["sources"]["CVE records"]
    assert e.find("baz")["installed"][0]["verdict"] == "affected" and e.find("baz")["state"] == "open", e.find("baz")


def t_damaged_record_copy_reopens_nothing_a_record_closed(e):
    baz_world(e, entries=[UPSTREAM_BAZ])
    e.check()
    os.unlink(os.path.join(e.state, "cverecords.json"))
    baz_world_finding = [f for f in e.findings() if f["pname"] == "baz"]
    assert not baz_world_finding, "1.60.3 is past the range: never a finding"
    # Make it a closed finding first: without the record it is open, with it closed.
    e.put("cve-CVE-2026-0004.json", cve_record("CVE-2026-0004", [DISTRO_BAZ]))
    e.check()
    assert e.find("baz")["state"] == "open"
    e.put("cve-CVE-2026-0004.json", cve_record("CVE-2026-0004", [UPSTREAM_BAZ]))
    os.unlink(os.path.join(e.state, "cverecords.json"))
    e.check()
    assert e.find("baz")["state"] == "resolved"
    # Damaged while the service is down: the tracker is judged without the
    # record, but what the record closed does not come back.
    with open(os.path.join(e.state, "cverecords.json"), "w") as fh:
        fh.write("{oops")
    fixture = os.path.join(e.fx, "cve-CVE-2026-0004.json")
    os.rename(fixture, fixture + ".off")
    os.makedirs(fixture)
    e.check()
    assert e.find("baz")["state"] == "resolved", e.find("baz")["events"]
    assert e.find("foo")["state"] == "open", "the tracker is still judged"


def t_cve_record_lowered_pair_is_no_name_match(e):
    name_match_world(e, [("namematch.json", 1, NM_HIT)])
    e.issues.append(issue(5, "CVE-2026-0005", "bar", [], "1.0"))
    e.write()
    e.put("cve-CVE-2026-0005.json", cve_record("CVE-2026-0005", [
        {"vendor": "Example", "product": "bar", "defaultStatus": "unaffected",
         "versions": [{"status": "affected", "version": "0", "lessThan": "0.9"}]}]))
    e.check()
    keys = [f["key"] for f in e.findings() if f["state"] == "open"]
    assert NM_KEY not in keys and "T:NIXPKGS-2026-0005:bar" not in keys, keys


def t_tracker_not_affected_pair_is_no_name_match(e):
    # The tracker's own range leaves bar 1.0 out (once seen: brotli 1.2.1
    # after the update, whose tracker finding closed and a name match took
    # its place). Its "not affected" is an answer, not silence.
    name_match_world(e, [("namematch.json", 1, NM_HIT)])
    e.check()
    assert nm_finding(e)["state"] == "open", "control: the tracker does not know the pair yet"
    e.issues.append(issue(5, "CVE-2026-0005", "bar", ["<0.9"], "0.8"))
    e.write()
    e.check()
    keys = [f["key"] for f in e.findings() if f["state"] == "open"]
    assert NM_KEY not in keys and "T:NIXPKGS-2026-0005:bar" not in keys, keys


# --- which pin to move (pins.rs): the lock's revisions as releases

S_PIN, S_NEW = "nixos-26.05.100.aaaaaaaaaaaa", "nixos-26.05.300.cccccccccccc"
U_PIN, U_MID, U_NEW = "nixos-26.11pre100.dddddddddddd", "nixos-26.11pre200.bbbbbbbbbbbb", "nixos-26.11pre300.eeeeeeeeeeee"
PINS_ROW = "pinned releases"


def pins_world(e, stable_foo="foo-1.2.1", unstable_foo="foo-1.2.0", unstable_rev=None, days=None, mid_foo="foo-1.2.1"):
    """foo 1.2.0 is installed and affected (fixed in 1.2.1). The stable pin
    holds stable_foo, the unstable pin unstable_foo; the newest stable
    release has 1.2.1, the newest unstable 1.3.0."""
    def node(ref, rev):
        return {"original": {"ref": ref}, "locked": {"rev": rev + "0" * 28, "lastModified": 1790000000}}
    lock = write_lock(e, {"nixpkgs": node("nixos-26.05", S_PIN.rsplit(".", 1)[1]),
                          "nixpkgs-unstable": node("nixos-unstable", unstable_rev or U_PIN.rsplit(".", 1)[1])})
    cfg = {"channels": {"stable": "nixos-26.05", "unstable": "nixos-unstable"}, "hints": {"update": "UPDATE-HINT"},
           "lock_file": lock, "lock_inputs": {"stable": "nixpkgs", "unstable": "nixpkgs-unstable"}}
    if days:
        cfg["update_delay_days"] = days
    e.put("config.json", cfg)
    e.put("pkg-nixos-unstable.json", packages(foo="foo-1.3.0"))
    e.put(f"pkg-release-{S_PIN}.json", packages(foo=stable_foo))
    e.put(f"pkg-release-{U_PIN}.json", packages(foo=unstable_foo))
    e.put(f"pkg-release-{U_MID}.json", packages(foo=mid_foo))
    release_list(e, [(S_PIN, 20), (S_NEW, 1)])
    # One list file serves both series: each channel keeps only its own.
    unstable = [(U_PIN, 20), (U_MID, 5), (U_NEW, 1)]
    with open(os.path.join(e.fx, "releases-list.xml"), encoding="utf-8") as f:
        xml = f.read()
    extra = "".join(
        f"<Contents><Key>fixture/{n}</Key><LastModified>{(NOW - timedelta(days=a)).strftime('%Y-%m-%dT%H:%M:%S.000Z')}</LastModified><Size>3500</Size></Contents>"
        for n, a in unstable)
    with open(os.path.join(e.fx, "releases-list.xml"), "w", encoding="utf-8") as f:
        f.write(xml.replace("</ListBucketResult>", extra + "</ListBucketResult>"))
    with open(os.path.join(e.fx, "pkg-nixos-unstable.release"), "w") as f:
        f.write(U_NEW)
    return lock


def todo_of(e, pname):
    out = e.run("show", e.find(pname)["id"]).stdout
    return [l.strip() for l in out.splitlines() if l.strip().startswith(("What to do:", "In the pinned releases:"))]


def t_pins_say_which_pin_to_move(e):
    """The brotli case: the copy comes from the unstable pin only, the stable
    pin already holds the fix. The advice moves unstable and nothing else."""
    pins_world(e)
    r = e.check()
    assert r.returncode == 0, r.stderr
    st = e.status()
    assert st["sources"][PINS_ROW]["ok"], st["sources"][PINS_ROW]
    assert S_PIN in st["sources"][PINS_ROW]["detail"] and U_PIN in st["sources"][PINS_ROW]["detail"], st["sources"][PINS_ROW]
    assert st.get("last_success"), "a full check"
    lines = todo_of(e, "foo")
    assert f"What to do: update unstable to the latest release ({U_NEW}), then rebuild" in lines, lines
    assert "In the pinned releases: stable: foo 1.2.1 (not affected); unstable: foo 1.2.0 (affected)" in lines, lines
    assert e.find("foo")["level"] == "critical", "the level is untouched"
    # The report groups by the advice and names the pin.
    html = open(report_path(e), encoding="utf-8").read()
    assert f"update unstable to the latest release ({U_NEW}), then rebuild" in html
    # The table of the report: each label's newest release beside its pin.
    t = e.status()["releases"]
    assert t["stable"]["pinned"] == S_PIN and t["unstable"]["pinned"] == U_PIN, t
    assert t["unstable"]["newest"] == U_NEW and "lagged" not in t["unstable"], t
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))
    assert {r["label"]: r.get("pinned") for r in data["releases"]} == {"stable": S_PIN, "unstable": U_PIN}, data["releases"]
    # Only the releases in use are kept: the newest of each channel and the pins'.
    assert index_files(e) == {S_PIN, U_PIN, S_NEW, U_NEW}, index_files(e)
    with open(os.path.join(e.root, "cache", "pins.json"), encoding="utf-8") as f:
        assert "releases" not in json.load(f), "the indexes are files of their own"


def t_pins_both_affected_move_both(e):
    pins_world(e, stable_foo="foo-1.2.0")
    e.check()
    lines = todo_of(e, "foo")
    assert f"What to do: update stable to the latest release ({S_NEW}) and unstable to the latest release ({U_NEW}), then rebuild" in lines, lines


def t_pins_affected_but_not_installed_is_no_source(e):
    """The stable pin holds an affected foo 1.1.0 that nothing here uses: the
    installed 1.2.0 comes from unstable, so only unstable moves."""
    pins_world(e, stable_foo="foo-1.1.0")
    e.check()
    lines = todo_of(e, "foo")
    assert f"What to do: update unstable to the latest release ({U_NEW}), then rebuild" in lines, lines


def t_pins_follow_the_update_wait(e):
    """With a wait the target is the release N days old when it holds the fix,
    else the newest, said as beyond the wait."""
    pins_world(e, days=3)
    e.check()
    assert f"What to do: update unstable to the newest release with lag ({U_MID}), then rebuild" in todo_of(e, "foo"), todo_of(e, "foo")
    other = Env()  # a release never changes: another world, not a rewritten one
    try:
        pins_world(other, days=3, mid_foo="foo-1.2.0")
        other.check()
        lines = todo_of(other, "foo")
    finally:
        other.close()
    assert f"What to do: update unstable to the latest release, newer than your update lag ({U_NEW}), then rebuild" in lines, lines


def t_pins_without_a_fixed_release_keep_the_advice(e):
    """The unstable pin is the source and no unstable release holds the fix:
    the stable channel's fix must not stand in for it."""
    pins_world(e)
    e.put("pkg-nixos-unstable.json", packages(foo="foo-1.2.0"))
    e.check()
    lines = todo_of(e, "foo")
    assert "What to do: UPDATE-HINT" in lines, lines


def t_pins_already_fixed_means_rebuild(e):
    """The lock was moved to fixed releases and the system not rebuilt yet."""
    lock = pins_world(e, unstable_foo="foo-1.2.1")
    os.utime(lock, (NOW.timestamp(), NOW.timestamp()))
    e.check(extra={"SEQNIX_TEST_SYSTEM_SWITCHED": stamp(-1)})
    lines = todo_of(e, "foo")
    assert "What to do: rebuild the system: the lock already holds the fix" in lines, lines
    # Switched after the lock was written: the copy comes from somewhere else (an overlay, another flake).
    e.check(extra={"SEQNIX_TEST_SYSTEM_SWITCHED": stamp(1)})
    assert "What to do: UPDATE-HINT" in todo_of(e, "foo"), todo_of(e, "foo")
    # Not known when the system was switched: no claim either.
    e.check()
    assert "What to do: UPDATE-HINT" in todo_of(e, "foo"), todo_of(e, "foo")


def t_pins_not_found_is_could_not_look(e):
    """A revision that is no release of the configured channels (a frozen
    commit): could not look for that pin, the row says so, the check stays full,
    and no "rebuild" is made of the pins that could be read."""
    lock = pins_world(e, unstable_rev="ffffffffffff")
    os.utime(lock, (NOW.timestamp(), NOW.timestamp()))
    e.check(extra={"SEQNIX_TEST_SYSTEM_SWITCHED": stamp(-1)})
    st = e.status()
    assert "unstable: not a release of the configured channels" in st["sources"][PINS_ROW]["detail"], st["sources"][PINS_ROW]
    assert st.get("last_success"), "never a reason for an incomplete check"
    lines = todo_of(e, "foo")
    assert "What to do: UPDATE-HINT" in lines and "In the pinned releases: stable: foo 1.2.1 (not affected); unstable: could not look" in lines, lines


def t_pins_on_the_newest_release_need_no_list(e):
    """A pin moved to the newest release, newer than any list at hand: found by
    the channel's own copy, nothing downloaded for it, and with the system not
    rebuilt yet the advice is to rebuild."""
    lock = pins_world(e, unstable_rev=U_NEW.rsplit(".", 1)[1])
    with open(os.path.join(e.fx, "releases-list.xml"), encoding="utf-8") as f:
        xml = f.read()
    with open(os.path.join(e.fx, "releases-list.xml"), "w", encoding="utf-8") as f:
        f.write(re.sub(r"<Contents><Key>fixture/" + re.escape(U_NEW) + r"</Key>.*?</Contents>", "", xml))
    os.utime(lock, (NOW.timestamp(), NOW.timestamp()))
    e.check(extra={"SEQNIX_TEST_SYSTEM_SWITCHED": stamp(-1)})
    st = e.status()
    assert f"unstable: {U_NEW}" in st["sources"][PINS_ROW]["detail"], st["sources"][PINS_ROW]
    assert index_files(e) == {S_PIN, S_NEW, U_NEW}, ("the pin's release is the channel's newest: one copy", index_files(e))
    got = [l for l in open(os.path.join(e.fx, "requests.log")).read().split() if l.endswith(f"/{U_NEW}/packages.json.br")]
    assert len(got) == 1, ("downloaded once, for the channel and the pin", got)
    lines = todo_of(e, "foo")
    assert "What to do: rebuild the system: the lock already holds the fix" in lines, lines


def strict(e, on=True):
    """Strict privacy switched on (or off) in the settings as they are."""
    path = os.path.join(e.fx, "config.json")
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["strict_privacy"] = on
    e.put("config.json", cfg)


def t_strict_privacy_pins_ask_for_nothing(e):
    """With strict privacy a pin is looked at only in a release the channels
    and the update wait hold anyway: the lists are not read and no index is
    downloaded for it (either would tell the release server which revision
    the lock pins). Another pin is "not looked at", never "fine", and its
    file of an earlier run is not kept."""
    lock = pins_world(e)
    e.check()
    assert index_files(e) == {S_PIN, U_PIN, S_NEW, U_NEW}, "control: without it the pins' releases are fetched"
    strict(e)
    os.utime(lock, (NOW.timestamp(), NOW.timestamp()))
    os.unlink(os.path.join(e.fx, "requests.log"))
    e.check(extra={"SEQNIX_TEST_SYSTEM_SWITCHED": stamp(-1)})
    asked = open(os.path.join(e.fx, "requests.log")).read().split()
    assert not [u for u in asked if "releases.nixos.org" in u or "nix-releases" in u], asked
    st = e.status()
    row = st["sources"][PINS_ROW]
    assert row["ok"] and row["detail"] == "stable: not looked at (strict privacy), unstable: not looked at (strict privacy)", row
    assert st.get("last_success"), "never a reason for an incomplete check"
    lines = todo_of(e, "foo")
    assert "What to do: UPDATE-HINT" in lines, lines
    assert "In the pinned releases: stable: not looked at (strict privacy); unstable: not looked at (strict privacy)" in lines, lines
    assert st["releases"]["unstable"]["pinned"] == "not looked at (strict privacy)", st["releases"]
    assert index_files(e) == {S_NEW, U_NEW}, ("the pins' files are not kept", index_files(e))


def t_strict_privacy_pin_on_a_release_at_hand_is_looked_at(e):
    """A pin on the channel's newest release is read from the copy the
    channel holds anyway: the advice works, and nothing is asked for it."""
    lock = pins_world(e, unstable_rev=U_NEW.rsplit(".", 1)[1])
    strict(e)
    os.utime(lock, (NOW.timestamp(), NOW.timestamp()))
    e.check(extra={"SEQNIX_TEST_SYSTEM_SWITCHED": stamp(-1)})
    row = e.status()["sources"][PINS_ROW]
    assert row["detail"] == f"stable: not looked at (strict privacy), unstable: {U_NEW}", row
    lines = todo_of(e, "foo")
    # The stable pin was not looked at: no "rebuild" made of the one that was.
    assert "What to do: UPDATE-HINT" in lines, lines
    assert not [u for u in open(os.path.join(e.fx, "requests.log")).read().split() if "nix-releases" in u]


def t_strict_privacy_pin_on_the_wait_release_is_looked_at(e):
    """A pin on the release of the update wait is read from the copy the
    wait holds anyway, found in the wait's own list."""
    pins_world(e, days=3, unstable_rev=U_MID.rsplit(".", 1)[1])
    strict(e)
    e.check()
    row = e.status()["sources"][PINS_ROW]
    assert f"unstable: {U_MID}" in row["detail"], row
    assert f"In the pinned releases: stable: {'foo 1.2.1 (not affected)'}; unstable: foo 1.2.1 (not affected)" in todo_of(e, "foo"), todo_of(e, "foo")


def requests_of(e):
    path = os.path.join(e.fx, "requests.log")
    return open(path).read().split() if os.path.exists(path) else []


def t_strict_privacy_asks_the_same_whatever_is_installed(e):
    """Two machines with the same settings and the same days, one with a
    critical finding, an affected kernel and other pins: with strict privacy
    every request is the same, in the same order. Without it the update wait
    and the pins tell them apart (the control)."""
    s_x = "nixos-26.05.200.ffffffffffff"  # 3 days old on day 1, never a channel's newest

    def machine(w, affected, on):
        pins_world(w, days=3, unstable_rev=None if affected else U_MID.rsplit(".", 1)[1])
        w.put(f"pkg-release-{s_x}.json", packages(foo="foo-1.2.1"))
        with open(os.path.join(w.fx, "releases-list.xml"), encoding="utf-8") as f:
            xml = f.read()
        when = (NOW - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        mine = f"<Contents><Key>fixture/{s_x}</Key><LastModified>{when}</LastModified><Size>3500</Size></Contents>"
        at = xml.index(f"<Contents><Key>fixture/{S_NEW}</Key>")
        with open(os.path.join(w.fx, "releases-list.xml"), "w", encoding="utf-8") as f:
            f.write(xml[:at] + mine + xml[at:])
        if not affected:
            w.inventory = [x for x in w.inventory if x != "foo-1.2.0"] + ["foo-1.2.1"]
            w.write()
        strict(w, on)
        for d in range(6):
            w.check(kernel="6.18.30" if affected else "6.18.59", extra={"SEQNIX_TEST_NOW": stamp(d)})
        return requests_of(w)

    worlds = [e, Env(), Env(), Env()]
    try:
        a = machine(worlds[0], True, True)
        assert worlds[0].find("foo")["level"] == "critical" and worlds[0].find("linux")["state"] == "open", "the test has its critical findings"
        b = machine(worlds[1], False, True)
        assert not [f for f in worlds[1].findings() if f["state"] == "open" and f["level"] in ("critical", "high")]
        lagged = lambda w: w.status()["releases"]["unstable"].get("lagged")
        assert lagged(worlds[0]) == lagged(worlds[1]) == U_NEW, (lagged(worlds[0]), lagged(worlds[1]))
        assert [u for u in a if s_x in u], "the wait took the release that is never a channel's newest"
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(a, b)) if x != y][:5]
        assert a == b, ("strict privacy: the requests differ", len(a), len(b), diff)
        c = machine(worlds[2], True, False)
        d = machine(worlds[3], False, False)
        assert c != d, "control: without strict privacy the requests tell the machines apart"
    finally:
        for w in worlds[1:]:
            w.close()


def t_pins_with_an_unreadable_lock_say_so(e):
    lock = pins_world(e)
    os.unlink(lock)
    r = e.check()
    assert r.returncode == 0, r.stderr
    st = e.status()
    row = st["sources"][PINS_ROW]
    assert row["ok"] is False and "the lock file could not be read" in row["error"], row
    assert st.get("last_success"), "never a reason for an incomplete check"
    assert "What to do: UPDATE-HINT" in todo_of(e, "foo"), todo_of(e, "foo")


def t_pins_need_a_lock(e):
    """Without a lock in the settings there is no row, no copy and no pin advice."""
    pins_world(e)
    e.check()
    assert os.path.exists(os.path.join(e.root, "cache", "pins.json"))
    e.put("config.json", {"channels": {"stable": "nixos-26.05", "unstable": "nixos-unstable"}, "hints": {"update": "UPDATE-HINT"}})
    e.check()
    st = e.status()
    assert PINS_ROW not in st["sources"], st["sources"].get(PINS_ROW)
    assert not os.path.exists(os.path.join(e.root, "cache", "pins.json"))
    assert "pins" not in e.find("foo")
    assert "What to do: UPDATE-HINT" in todo_of(e, "foo")


def t_cve_records_can_be_switched_off(e):
    baz_world(e, entries=[UPSTREAM_BAZ])
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "cve_records": False})
    os.makedirs(e.state, exist_ok=True)
    with open(os.path.join(e.state, "cverecords.json"), "w") as fh:
        fh.write("[]")  # a damaged copy costs nothing when the records are not used
    e.check()
    assert e.status().get("last_success"), "switched off, a damaged copy does not cost the full check"
    assert e.find("baz")["confidence"] == "version-unknown"
    assert "CVE records" not in e.status()["sources"]
    assert not os.path.exists(os.path.join(e.state, "cverecords.json")), "nothing is asked"
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "cve_records": "yes"})
    e.check()
    assert e.status()["sources"]["settings"]["ok"] is False, "a value that is not true or false is an error"


def t_nvd_can_be_switched_off(e):
    # Three findings lean on the NVD: baz (a tracker finding the NVD's range
    # made critical), openssh (a KEV entry the NVD's range made critical) and
    # bar (a name match). Off: only the name match closes, with its own
    # reason; the other two fall back to what the other sources say.
    nvd_installed(e, [("baz", "baz-1.5")])
    e.issues.append(issue(6, "CVE-2026-0006", "baz", [], "1.5"))
    e.kev += [kev_entry("CVE-2026-0006", "Example", "Baz", "Example Baz Vulnerability", added=0),
              kev_entry("CVE-2026-0008", "OpenBSD", "OpenSSH", "OpenSSH Example", added=0),
              kev_entry("CVE-2026-0005", "Example", "Bar", "Example Bar Vulnerability")]
    env = nvd_world(e, [nvd_rec("CVE-2026-0006", "baz", end_excl="2.0"),
                        nvd_rec("CVE-2026-0008", "openssh", version="10.6", update="p1")])
    e.write()
    on = {"channels": {"stable": "nixos-26.05"}}
    e.put("config.json", on)
    r = e.run("check", "--name-match", "now", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    put_name_match(e, [("namematch.json", 0, NM_HIT)])
    e.check()
    nvd_dir = os.path.join(e.root, "cache", "nvd")
    year_file = os.path.join(nvd_dir, f"{NOW.year}.txt")
    assert os.path.exists(year_file) and os.path.exists(os.path.join(e.state, "nvdranges.txt"))
    assert e.find("baz")["confidence"] == "nvd-range" and e.find("baz")["level"] == "critical"
    ssh = next(f for f in e.findings() if f["key"] == "K:CVE-2026-0008")
    assert ssh["level"] == "critical" and ssh["confidence"] == "nvd-range", ssh
    assert nm_finding(e)["state"] == "open"
    with open(os.path.join(nvd_dir, "mine.txt"), "w") as fh:
        fh.write("not seqnix's")

    # Settings that cannot be read: nothing downloaded, removed or closed,
    # not even with --name-match now. An old year gone from the copy would
    # be downloaded again by a scan; meanwhile the kept ranges stand in.
    old_year = os.path.join(nvd_dir, "2002.txt")
    os.remove(old_year)
    # No last result either: a name match nobody looked at stays open.
    os.remove(os.path.join(e.state, "namematch.json"))
    e.put("config.json", dict(on, nvd="off"))
    e.run("check", "--name-match", "now", "--quiet", extra=env)
    st = e.status()["sources"]
    assert st["settings"]["ok"] is False, "a value that is not true or false is an error"
    assert st[NM_ROW]["ok"] is False and "settings cannot be read" in st[NM_ROW]["error"], st[NM_ROW]
    assert not os.path.exists(old_year), "no download with settings that cannot be read"
    assert os.path.exists(os.path.join(nvd_dir, "state.json")), "and no removal"
    assert os.path.exists(os.path.join(e.state, "nvdranges.txt"))
    assert nm_finding(e)["state"] == "open", "nothing closes for a switch that cannot be read"
    assert e.find("baz")["level"] == "critical", ("the kept ranges are still used", st.get("NVD ranges"))
    # Mended before the scan is due: the row no longer says the settings are broken.
    e.put("config.json", on)
    e.check()
    row = e.status()["sources"][NM_ROW]
    assert "settings" not in row.get("error", ""), row

    # Off. The last full check is forgotten first: it must be this run's.
    sp = os.path.join(e.state, "status.json")
    with open(sp, encoding="utf-8") as fh:
        status = json.load(fh)
    status.pop("last_success", None)
    with open(sp, "w") as fh:
        json.dump(status, fh)
    e.put("config.json", dict(on, nvd=False))
    r = e.run("check", "--name-match", "now", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    nm = nm_finding(e)
    assert nm["state"] == "resolved", nm["state"]
    assert nm["events"][-1]["text"] == "the source that found it was switched off in the settings", nm["events"][-1]
    ssh = next(f for f in e.findings() if f["key"] == "K:CVE-2026-0008")
    assert ssh["state"] == "open" and ssh["level"] == "high" and ssh["confidence"] == "manual", "a KEV entry stays, without the NVD's range"
    baz = e.find("baz")
    assert baz["confidence"] == "version-unknown" and baz["level"] != "critical", (baz["confidence"], baz["level"])
    st = e.status()
    assert NM_ROW not in st["sources"] and "NVD ranges" not in st["sources"], sorted(st["sources"])
    assert st.get("last_success"), "off is no reason for an incomplete check"
    for name in ("state.json", "modified.txt", f"{NOW.year}.txt", "2002.txt"):
        assert not os.path.exists(os.path.join(nvd_dir, name)), name
    assert os.path.exists(os.path.join(nvd_dir, "mine.txt")), "only seqnix's own files are removed"
    assert not os.path.exists(os.path.join(e.state, "namematch.json"))
    assert not os.path.exists(os.path.join(e.state, "nvdranges.txt"))
    assert "the NVD is switched off in the settings" in e.run("status").stdout

    # On again, the name match finds bar again two days later: it was told
    # before it was switched off, so it is not news.
    e.put("config.json", on)
    p = os.path.join(e.state, "findings.json")
    with open(p, encoding="utf-8") as fh:
        store = json.load(fh)
    told = store["findings"][NM_KEY]["notified_level"]
    store["findings"][NM_KEY]["resolved_at"] = stamp(-2)
    with open(p, "w") as fh:
        json.dump(store, fh)
    put_name_match(e, [("namematch.json", 0, NM_HIT)])
    e.clear_calls()
    e.check()
    nm = nm_finding(e)
    assert nm["state"] == "open" and nm["notified_level"] == told and told, (nm["notified_level"], told)
    assert not e.calls(), e.calls()


# --- the NixOS system service: one check, each user told by `seqnix deliver`

SERVICE = {"SEQNIX_ROLE": "service"}


def as_user(e, name, **more):
    """A user of the NixOS module: own state, the service's results."""
    d = os.path.join(e.root, "users", name)
    os.makedirs(d, exist_ok=True)
    env = {"SEQNIX_SHARED_STATE": e.state, "SEQNIX_STATE": d, "HOME": d, "USER": name}
    env.update(more)
    return env


def told(e, env, *args):
    """What one `seqnix deliver` (or another command) notified."""
    e.clear_calls()
    r = e.run(*(args or ("deliver",)), extra=env)
    assert r.returncode == 0, (args, r.returncode, r.stderr)
    return e.calls()


def t_service_check_shares_two_files_and_tells_nobody(e):
    r = e.check(extra=SERVICE)
    assert r.returncode == 0, r.stderr
    assert e.calls() == [], "the service reaches no desktop: users' own units tell them"
    mode = lambda n: oct(os.stat(os.path.join(e.state, n)).st_mode & 0o777)
    assert mode("status.json") == mode("findings.json") == "0o644", (mode("status.json"), mode("findings.json"))
    assert mode("lock") == mode("issues.json") == mode("kev.json") == "0o600", "everything else stays private, the lock above all"
    assert oct(os.stat(e.state).st_mode & 0o777) == "0o755"
    assert not os.path.exists(os.path.join(e.state, "report.html")), "no report in the service's folder"
    f = e.find("foo")
    assert f["notified_level"] is None and f.get("episode"), f
    # Settings broken, then mended: every user stops seeing "broken" at the
    # next tick, not at the next due check.
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "nvd": "off"})
    e.run("check", "--quiet", "--name-match", "skip", extra=SERVICE)
    assert "settings" in e.status()["sources"]
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}})
    e.run("check", "--only-if-due", "--quiet", "--name-match", "skip", extra=dict(SERVICE, SEQNIX_TEST_NOW=stamp(0.05)))
    assert "settings" not in e.status()["sources"], "mended settings show at once"


def t_users_are_told_by_their_own_deliver(e):
    e.check(extra=SERVICE)
    alice, bob = as_user(e, "alice"), as_user(e, "bob")
    calls = told(e, alice)
    assert len(calls) == 1 and "SQ-0001 foo 1.2.0" in calls[0], calls
    assert told(e, alice) == [], "told once"
    assert len(told(e, bob)) == 1, "each user is told once"
    assert e.find("foo")["notified_level"] is None, "the shared history is never written by a user"
    # Reading commands read the service's results; a check is not a user's.
    assert "foo" in e.run("list", extra=alice).stdout
    r = e.run("check", "--quiet", extra=alice)
    assert r.returncode == 1 and "system service" in r.stderr, (r.returncode, r.stderr)
    # One user's ignore is that user's only.
    carol = as_user(e, "carol")
    assert e.run("ignore", "SQ-0001", "--reason", "mine", extra=carol).returncode == 0
    assert told(e, carol) == [], "carol hid it for herself"
    assert e.run("list", "--state", "ignored", extra=bob).stdout.count("foo") == 0
    # Found again after more than a day: told again, from its new episode.
    e.inventory = [n for n in e.inventory if not n.startswith("foo-")]
    e.write()
    e.check(extra=SERVICE)
    assert e.find("foo")["state"] == "resolved"
    p = os.path.join(e.state, "findings.json")
    with open(p, encoding="utf-8") as fh:
        store = json.load(fh)
    for f in store["findings"].values():
        if f["pname"] == "foo":
            f["resolved_at"] = stamp(-2)
    with open(p, "w") as fh:
        json.dump(store, fh)
    e.inventory.append("foo-1.2.0")
    e.write()
    later = {"SEQNIX_TEST_NOW": stamp(1)}
    e.check(extra=dict(SERVICE, **later))
    assert len(told(e, dict(alice, **later))) == 1, "found again: told again"
    # The user's report is built from the service's results.
    assert os.path.exists(os.path.join(e.root, "users", "alice", "report.html"))


def t_users_hear_of_failures_as_the_owner_chose(e):
    e.check(extra=SERVICE)
    everyone = {"SEQNIX_FAILURES_TO": "everyone"}
    alice, bob = as_user(e, "alice", **everyone), as_user(e, "bob")
    told(e, alice), told(e, bob)
    with open(os.path.join(e.state, "service-result"), "w") as fh:
        json.dump({"result": "exit-code", "status": "1", "at": stamp(0)}, fh)
    calls = told(e, alice)
    assert len(calls) == 1 and "failed" in calls[0], calls
    assert told(e, alice) == [], "said once per failed run"
    assert told(e, bob) == [], "bob is not one of those who hear of failures"
    # Days without a full check: the stale warning, to the same users.
    later = {"SEQNIX_TEST_NOW": stamp(4)}
    assert any("failing for" in c for c in told(e, dict(alice, **later))), "the stale warning"
    assert told(e, dict(bob, **later)) == []
    # Results that cannot be read: said once three days have passed so.
    dora = as_user(e, "dora", **everyone)
    dora["SEQNIX_SHARED_STATE"] = os.path.join(e.root, "nothing-here")
    assert told(e, dora) == [], "not yet"
    assert len(told(e, dict(dora, **later))) == 1
    assert told(e, dict(dora, **later)) == []


def t_machine_ignores_hold_for_every_user(e):
    e.check(extra=SERVICE)
    key = e.find("foo")["key"]
    e.put("config.json", {"channels": {"stable": "nixos-26.05"},
                          "ignore": [{"key": key, "level": "critical", "reason": "accepted by the owner"}]})
    alice = as_user(e, "alice")
    assert told(e, alice) == [], "accepted for every user"
    out = e.run("show", "SQ-0001", extra=alice).stdout
    assert "Ignored for every user: accepted by the owner" in out, out
    # A user's own ignore never copies the machine's into the user's file,
    # and the machine's is not the user's to undo.
    assert e.run("ignore", "SQ-0002", "--reason", "mine", extra=alice).returncode == 0
    with open(os.path.join(e.root, "users", "alice", "ignore.json"), encoding="utf-8") as fh:
        own = json.load(fh)
    assert list(own) == ["SQ-0002"], own
    r = e.run("ignore", "SQ-0001", "--undo", extra=alice)
    assert r.returncode == 1 and "every user" in r.stdout, (r.returncode, r.stdout)
    # Its level rises above the one accepted: it holds no more. (Lowered
    # here to show the rule: accepted at medium, the finding is critical.)
    e.put("config.json", {"channels": {"stable": "nixos-26.05"},
                          "ignore": [{"key": key, "level": "medium", "reason": "accepted by the owner"}]})
    assert len(told(e, as_user(e, "bob"))) == 1


def t_selftest(e):
    assert e.run("selftest").returncode == 0


# --- the update wait (delayed.rs): what the release N days old holds

R_OLD, R_MID, R_NEW = "nixos-26.05.100.aaaaaaaaaaaa", "nixos-26.05.200.bbbbbbbbbbbb", "nixos-26.05.300.cccccccccccc"
R_X = "nixos-26.05.350.eeeeeeeeeeee"  # between R_NEW and a later release, never a channel's newest
DELAY_ROW = "delayed releases"


def release_list(e, entries, channel="nixos-26.05", per_page=1000):
    """The bucket's list of the channel's series, (name, days ago) each, in pages of
    per_page releases; the channel is on the last one."""
    for start in range(0, len(entries), per_page):
        part = entries[start:start + per_page]
        more = start + per_page < len(entries)
        xml = ['<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
               f'<Name>nix-releases</Name><IsTruncated>{"true" if more else "false"}</IsTruncated>']
        if more:
            xml.append(f"<NextMarker>fixture/{part[-1][0]}/</NextMarker>")
        for name, ago in part:
            when = (NOW - timedelta(days=ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            xml.append(f"<Contents><Key>fixture/{name}</Key><LastModified>{when}</LastModified><Size>3500</Size></Contents>")
        for name, _ in part:
            xml.append(f"<CommonPrefixes><Prefix>fixture/{name}/</Prefix></CommonPrefixes>")
        xml.append("</ListBucketResult>")
        page = "releases-list.xml" if start == 0 else f"releases-list-{entries[start - 1][0]}.xml"
        with open(os.path.join(e.fx, page), "w", encoding="utf-8") as f:
            f.write("".join(xml))
    with open(os.path.join(e.fx, f"pkg-{channel}.release"), "w") as f:
        f.write(entries[-1][0])


def stale_list(e):
    """The kept list of releases is more than a day old: it is read again."""
    path = os.path.join(e.root, "cache", "pkgindex.json")
    with open(path, encoding="utf-8") as f:
        index = json.load(f)
    index["stable"]["delayed"]["listed"] = stamp(-2)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(index, f)


def delay_world(e, days=3):
    """Three releases, 10, 5 and 1 day old: the newest has the fixed foo and kernel, the one 5 days old does not."""
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "hints": {"update": "UPDATE-HINT"}, "update_delay_days": days})
    e.put("pkg-nixos-26.05.json", packages(linux_6_18="linux-6.18.40"))
    e.put(f"pkg-release-{R_MID}.json", packages(foo="foo-1.2.0", linux_6_18="linux-6.18.31"))
    e.put(f"pkg-release-{R_OLD}.json", packages(foo="foo-1.1.0", linux_6_18="linux-6.18.20"))
    release_list(e, [(R_OLD, 10), (R_MID, 5), (R_NEW, 1)])


def t_delay_shows_the_release_n_days_old(e):
    """With a 3-day wait the release 5 days old is the one an update wait
    would take: its rows are shown next to the newest release's, for the
    tracker finding and the kernel finding, and nothing else changes."""
    def todo(env, pname):
        out = env.run("show", env.find(pname)["id"]).stdout
        return [l for l in out.splitlines() if l.strip().startswith(("What to do:", "Level:", "State:"))]
    plain = Env()
    try:
        plain.put("pkg-nixos-26.05.json", packages(linux_6_18="linux-6.18.40"))
        release_list(plain, [(R_OLD, 10), (R_MID, 5), (R_NEW, 1)])
        plain.check(kernel="6.18.30")
        before = {f["pname"]: f for f in plain.findings()}
        said = {pn: todo(plain, pn) for pn in ("foo", "linux")}
        told = plain.calls()
    finally:
        plain.close()
    delay_world(e)
    # The list in two pages: the second one is asked for by the marker of the first.
    release_list(e, [(R_OLD, 10), (R_MID, 5), (R_NEW, 1)], per_page=2)
    r = e.check(kernel="6.18.30")
    assert r.returncode == 0, r.stderr
    st = e.status()
    assert st["sources"][DELAY_ROW]["ok"] and R_MID in st["sources"][DELAY_ROW]["detail"], st["sources"].get(DELAY_ROW)
    assert st.get("last_success"), "a full check"
    foo = e.find("foo")
    rel = foo["releases"]["stable"]
    assert rel["days"] == 3 and rel["newest"]["release"] == R_NEW and rel["newest"]["rows"] == [["foo", "1.2.1", "unaffected"]], rel
    assert rel["delayed"]["release"] == R_MID and rel["delayed"]["rows"] == [["foo", "1.2.0", "affected"]], rel["delayed"]
    assert rel["delayed"]["published"].startswith(day(-5)), rel["delayed"]["published"]
    # Only shown: level, type, confidence, fix and advice are those of a run without the wait.
    for pn in ("foo", "linux"):
        a, b = e.find(pn), before[pn]
        for k in ("level", "type", "confidence", "fix", "state", "installed"):
            assert a[k] == b[k], f"{pn}.{k}: {a[k]!r} with the wait, {b[k]!r} without"
    for pn in ("foo", "linux"):
        assert todo(e, pn) == said[pn], f"{pn}: {todo(e, pn)} with the wait, {said[pn]} without"
    assert e.calls() == told, "the same notifications"
    lx = e.find("linux")["releases"]["stable"]
    assert lx["newest"]["rows"] == [["linux_6_18", "6.18.40", "unaffected"]], lx
    assert lx["delayed"]["rows"] == [["linux_6_18", "6.18.31", "affected"]], lx
    out = e.run("show", foo["id"]).stdout
    assert "In the newest stable release with lag (3 days): foo 1.2.0 (affected)" in out, out
    rows = report_lines(e, foo["id"])
    assert not [k for k in rows if k.startswith("In the ")], f"drawn from values, not listed: {rows}"


def t_delay_listing_down_costs_nothing(e):
    """No list of releases: its own failed row, still a full check, and the
    card says it could not look. A later failure keeps the release already
    found (a release only gets older)."""
    delay_world(e)
    os.rename(os.path.join(e.fx, "releases-list.xml"), os.path.join(e.fx, "releases-list.off"))
    e.check()
    st = e.status()
    assert st["sources"][DELAY_ROW]["ok"] is False and st.get("last_success"), st["sources"].get(DELAY_ROW)
    assert e.find("foo")["releases"]["stable"]["delayed"] == {"unknown": True}
    assert "In the newest stable release with lag (3 days): could not look" in e.run("show", e.find("foo")["id"]).stdout
    os.rename(os.path.join(e.fx, "releases-list.off"), os.path.join(e.fx, "releases-list.xml"))
    e.check()
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID
    # The list goes away again after a day: the release found stays.
    stale_list(e)
    os.rename(os.path.join(e.fx, "releases-list.xml"), os.path.join(e.fx, "releases-list.off"))
    e.check()
    assert e.status()["sources"][DELAY_ROW]["ok"] is False
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID, "the kept release is still that old"
    # Days later, still no list: the kept one answers, the newest is now old enough.
    e.check(extra={"SEQNIX_TEST_NOW": stamp(2.5)})
    assert e.status()["sources"][DELAY_ROW]["ok"] is False
    d = e.find("foo")["releases"]["stable"]["delayed"]
    assert d["release"] == R_NEW and d["rows"] == [["foo", "1.2.1", "unaffected"]], d


def t_delay_moves_on_the_day(e):
    """The list is read once a day, the release is chosen on every run: the
    newest release is taken the day it turns N days old, without a download
    of its own, and keeps its rows when the channel moves on."""
    delay_world(e)
    release_list(e, [(R_OLD, 10), (R_MID, 5), (R_NEW, 2.5)])
    e.check()
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID
    os.rename(os.path.join(e.fx, "releases-list.xml"), os.path.join(e.fx, "releases-list.off"))
    later = {"SEQNIX_TEST_NOW": stamp(0.6)}
    e.check(extra=later)
    st = e.status()["sources"][DELAY_ROW]
    assert st["ok"], f"the kept list answers within a day: {st}"
    d = e.find("foo")["releases"]["stable"]["delayed"]
    assert d["release"] == R_NEW and d["rows"] == [["foo", "1.2.1", "unaffected"]], d
    # The channel moves on: the release 3 days old is still the one that was
    # the newest, and its rows are kept, not "could not look" (no index of
    # its own exists in the fixtures).
    newer = "nixos-26.05.400.dddddddddddd"
    e.put("pkg-nixos-26.05.json", packages(foo="foo-1.2.2", linux_6_18="linux-6.18.40"))
    new_release(e, "nixos-26.05", newer)
    e.check(extra=later)
    rel = e.find("foo")["releases"]["stable"]
    assert rel["newest"]["release"] == newer and rel["newest"]["rows"] == [["foo", "1.2.2", "unaffected"]], rel["newest"]
    assert rel["delayed"]["release"] == R_NEW and rel["delayed"]["rows"] == [["foo", "1.2.1", "unaffected"]], rel["delayed"]


def calm(e):
    """Nothing critical or high is open as the next check starts (the level
    the last check left decides whether the wait must be exact)."""
    p = os.path.join(e.state, "findings.json")
    with open(p, encoding="utf-8") as fh:
        store = json.load(fh)
    for f in store["findings"].values():
        f["level"] = "info"
    with open(p, "w") as fh:
        json.dump(store, fh)


def t_delay_takes_a_release_at_hand_within_two_days(e):
    """A release that was never a channel's newest here (the channel
    released twice between two checks) is downloaded only when no release
    at hand was published at most two days before it, or while something
    critical or high is open: then the wait is the exact one."""
    delay_world(e)
    e.check()
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID
    r4 = "nixos-26.05.400.dddddddddddd"
    # R_X was never a channel's newest here: taking it costs a download.
    e.put(f"pkg-release-{R_X}.json", packages(foo="foo-1.2.1", linux_6_18="linux-6.18.40"))
    e.put(f"pkg-release-{r4}.json", packages(foo="foo-1.2.2", linux_6_18="linux-6.18.40"))
    later = {"SEQNIX_TEST_NOW": stamp(1)}
    # R_MID was published a day and a half before R_X: at hand, so taken.
    release_list(e, [(R_OLD, 11), (R_MID, 5.5), (R_X, 4), (r4, 0.5)])
    new_release(e, "nixos-26.05", r4)
    stale_list(e)
    calm(e)
    e.check(extra=later)
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID, "at hand and close enough: no download"
    assert not index_downloads(e, R_X)
    # Something high is open: the exact release, downloaded.
    calm(e)
    p = os.path.join(e.state, "findings.json")
    with open(p, encoding="utf-8") as fh:
        store = json.load(fh)
    for f in store["findings"].values():
        if f["pname"] == "foo":
            f["level"] = "high"
    with open(p, "w") as fh:
        json.dump(store, fh)
    stale_list(e)
    e.check(extra=later)
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_X, "with a high finding open it is the exact one"
    assert len(index_downloads(e, R_X)) == 1


def t_delay_downloads_when_the_release_at_hand_is_too_old(e):
    """More than two days between the release at hand and the one N days
    old: the exact one is downloaded, nothing serious open or not."""
    delay_world(e)
    e.check()
    e.put(f"pkg-release-{R_X}.json", packages(foo="foo-1.2.1", linux_6_18="linux-6.18.40"))
    r4 = "nixos-26.05.400.dddddddddddd"
    e.put(f"pkg-release-{r4}.json", packages(foo="foo-1.2.2", linux_6_18="linux-6.18.40"))
    release_list(e, [(R_OLD, 11), (R_MID, 7.5), (R_X, 4), (r4, 0.5)])
    new_release(e, "nixos-26.05", r4)
    stale_list(e)
    calm(e)
    e.check(extra={"SEQNIX_TEST_NOW": stamp(1)})
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_X, "R_MID is three and a half days older: too far"
    assert len(index_downloads(e, R_X)) == 1


def t_delay_keeps_what_the_channel_had_and_downloads_nothing_for_it(e):
    """The channel releases daily and the checks follow it: each release is
    downloaded once, when it is the newest, and its file is kept until the
    wait takes it N days later. A release the checks never saw as the newest
    is stood in for by the one before it. The files stay few."""
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "update_delay_days": 3})
    names = [f"nixos-26.05.{500 + k}.{k:012x}" for k in range(12)]
    for k, name in enumerate(names):
        e.put(f"pkg-release-{name}.json", packages(foo=f"foo-1.{k}.0"))
    skipped = names[5]
    for k in range(12):
        if k == 5:
            continue  # no check that day: names[5] is never the newest here
        now = stamp(k + 0.2)
        release_list(e, [(n, -j) for j, n in enumerate(names[:k + 1])])
        if k:
            new_release(e, "nixos-26.05", names[k])
            stale_list(e)
            calm(e)
        e.check(extra={"SEQNIX_TEST_NOW": now})
        d = e.find("foo")["releases"]["stable"]["delayed"]
        if k >= 3:
            want = names[k - 3] if k - 3 != 5 else names[4]
            assert d.get("release") == want, (k, d.get("release"), want)
        assert len(index_files(e)) <= 7, (k, sorted(index_files(e)))
    for k, name in enumerate(names):
        got = index_downloads(e, name)
        assert len(got) == (0 if name == skipped else 1), (name, got)


def t_strict_privacy_wait_does_not_follow_what_is_open(e):
    """With strict privacy the release N days old is chosen from the
    channels alone: a release at hand within two days stands in whether or
    not something critical or high is open, so the downloads do not tell."""
    got = {}
    for serious in (False, True):
        env = e if not serious else Env()
        try:
            delay_world(env)
            strict(env)
            env.check()
            r4 = "nixos-26.05.400.dddddddddddd"
            env.put(f"pkg-release-{R_X}.json", packages(foo="foo-1.2.1", linux_6_18="linux-6.18.40"))
            env.put(f"pkg-release-{r4}.json", packages(foo="foo-1.2.2", linux_6_18="linux-6.18.40"))
            release_list(env, [(R_OLD, 11), (R_MID, 5.5), (R_X, 4), (r4, 0.5)])
            new_release(env, "nixos-26.05", r4)
            stale_list(env)
            calm(env)
            if serious:
                p = os.path.join(env.state, "findings.json")
                with open(p, encoding="utf-8") as fh:
                    store = json.load(fh)
                for f in store["findings"].values():
                    f["level"] = "critical"
                with open(p, "w") as fh:
                    json.dump(store, fh)
            env.check(extra={"SEQNIX_TEST_NOW": stamp(1)})
            got[serious] = (env.find("foo")["releases"]["stable"]["delayed"]["release"], len(index_downloads(env, R_X)))
        finally:
            if env is not e:
                env.close()
    assert got[False] == got[True] == (R_MID, 0), got


def t_delay_takes_a_release_at_hand_at_once(e):
    """A newer candidate whose index is at hand (here the channel's newest
    release until a moment ago) costs nothing: it is taken at once, nothing
    serious open or not, and not downloaded again."""
    delay_world(e)
    e.check()
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID
    r4 = "nixos-26.05.400.dddddddddddd"
    e.put(f"pkg-release-{r4}.json", packages(foo="foo-1.2.2", linux_6_18="linux-6.18.40"))
    release_list(e, [(R_OLD, 11), (R_MID, 6), (R_NEW, 4), (r4, 0.5)])
    new_release(e, "nixos-26.05", r4)
    stale_list(e)
    p = os.path.join(e.state, "findings.json")
    with open(p, encoding="utf-8") as fh:
        store = json.load(fh)
    for f in store["findings"].values():
        f["level"] = "info"
    with open(p, "w") as fh:
        json.dump(store, fh)
    e.check(extra={"SEQNIX_TEST_NOW": stamp(1)})
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_NEW
    assert len(index_downloads(e, R_NEW)) == 1, ("once, when it was the newest", index_downloads(e, R_NEW))
    assert index_files(e) == {R_NEW, r4}, index_files(e)


def t_delay_is_never_newer_than_the_newest(e):
    """The copy of the newest release is kept up to a week, the list is read
    daily: a release the list calls N days old but newer than that copy is
    not shown as older than the "newest" one. The copy itself is then the
    release the wait allows."""
    delay_world(e)
    release_list(e, [(R_OLD, 10), (R_MID, 5)])
    e.check()
    release_list(e, [(R_OLD, 10), (R_MID, 5), (R_NEW, 4)])
    e.put(f"pkg-release-{R_NEW}.json", packages(foo="foo-9.9.9"))
    stale_list(e)
    e.check()
    assert e.status()["sources"][DELAY_ROW]["ok"], e.status()["sources"][DELAY_ROW]
    rel = e.find("foo")["releases"]["stable"]
    assert rel["newest"]["release"] == R_MID, rel["newest"]
    assert rel["delayed"]["release"] == R_MID and rel["delayed"]["rows"] == rel["newest"]["rows"], rel["delayed"]
    # A closed finding keeps what it had, and shows none of it: it is as old as the finding.
    e.inventory = [x for x in e.inventory if x != "foo-1.2.0"] + ["foo-1.2.1"]
    e.write()
    e.check()
    foo = e.find("foo")
    assert foo["state"] == "resolved" and "with lag" not in e.run("show", foo["id"]).stdout


def t_delay_newest_copy_outside_the_list(e):
    """The newest copy is a release the list does not name (unstable moved
    to its next series while the copy is kept): the release chosen is the
    newest one not newer than that copy and old enough, not "none"."""
    delay_world(e)
    release_list(e, [(R_OLD, 10), (R_MID, 5)])
    with open(os.path.join(e.fx, "pkg-nixos-26.05.release"), "w") as f:
        f.write("nixos-26.05.150.eeeeeeeeeeee")
    e.check()
    d = e.find("foo")["releases"]["stable"]["delayed"]
    assert d.get("release") == R_OLD and d["rows"] == [["foo", "1.1.0", "affected"]], d


def t_delay_index_down_keeps_the_list(e):
    """The index of the chosen release cannot be fetched: the row fails, the
    list just read is kept (not read again every run), and the release is
    taken once its index answers."""
    delay_world(e)
    os.rename(os.path.join(e.fx, f"pkg-release-{R_MID}.json"), os.path.join(e.fx, "mid.off"))
    e.check()
    assert e.status()["sources"][DELAY_ROW]["ok"] is False and e.status().get("last_success")
    assert e.find("foo")["releases"]["stable"]["delayed"] == {"unknown": True}
    os.rename(os.path.join(e.fx, "releases-list.xml"), os.path.join(e.fx, "releases-list.off"))
    os.rename(os.path.join(e.fx, "mid.off"), os.path.join(e.fx, f"pkg-release-{R_MID}.json"))
    e.check()
    assert e.status()["sources"][DELAY_ROW]["ok"], e.status()["sources"][DELAY_ROW]
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID


def t_delay_other_wait_is_no_answer(e):
    """The wait changed and the index of the new choice cannot be fetched:
    the release chosen for the old wait is not shown as the new one."""
    delay_world(e)
    e.check()
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID
    os.rename(os.path.join(e.fx, f"pkg-release-{R_OLD}.json"), os.path.join(e.fx, "old.off"))
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "hints": {"update": "UPDATE-HINT"}, "update_delay_days": 7})
    e.check()
    assert e.status()["sources"][DELAY_ROW]["ok"] is False
    rel = e.find("foo")["releases"]["stable"]
    assert rel["days"] == 7 and rel["delayed"] == {"unknown": True}, rel


def t_delay_none_old_enough(e):
    """A series younger than the wait has no release that old: said, not
    guessed from another series."""
    delay_world(e, days=30)
    e.check()
    assert e.status()["sources"][DELAY_ROW]["ok"], e.status()["sources"][DELAY_ROW]
    assert e.find("foo")["releases"]["stable"]["delayed"] == {"none": True}
    assert "release with lag (30 days): none old enough yet" in e.run("show", e.find("foo")["id"]).stdout


def t_delay_follows_the_settings(e):
    """Another wait is another release, the newest release itself needs no
    second download, and switching the wait off leaves nothing behind."""
    delay_world(e)
    e.check()
    assert e.find("foo")["releases"]["stable"]["delayed"]["release"] == R_MID
    cfg = {"channels": {"stable": "nixos-26.05"}, "hints": {"update": "UPDATE-HINT"}, "update_delay_days": 7}
    e.put("config.json", cfg)
    e.check()
    d = e.find("foo")["releases"]["stable"]["delayed"]
    assert d["release"] == R_OLD and d["rows"] == [["foo", "1.1.0", "affected"]], d
    # The table of the report: the newest release and the one the wait lands on.
    t = e.status()["releases"]["stable"]
    assert t["channel"] == "nixos-26.05" and t["lagged"] == R_OLD and t["days"] == 7 and t["newest"] not in ("", R_OLD), t
    assert "pinned" not in t, "no lock, no pin column"
    # The newest release is already old enough: no index of its own is fetched.
    release_list(e, [(R_OLD, 10), (R_MID, 5), (R_NEW, 4)])
    stale_list(e)
    e.put("config.json", dict(cfg, update_delay_days=3))
    e.check()
    assert e.status()["sources"][DELAY_ROW]["ok"], e.status()["sources"][DELAY_ROW]
    d = e.find("foo")["releases"]["stable"]["delayed"]
    assert d["release"] == R_NEW and d["rows"] == [["foo", "1.2.1", "unaffected"]], d
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "hints": {"update": "UPDATE-HINT"}})
    e.check()
    assert "releases" not in e.find("foo") and DELAY_ROW not in e.status()["sources"], "off leaves nothing"
    assert "lagged" not in e.status()["releases"]["stable"], "off leaves no column"
    with open(os.path.join(e.root, "cache", "pkgindex.json"), encoding="utf-8") as f:
        assert "delayed" not in json.load(f)["stable"]



# ------------------------------------------------- silence and odd shapes in the feeds

def t_issue_without_suggestions_keeps_its_findings(e):
    # The field missing, null, empty, or none of its items readable: the
    # package is as vulnerable as before, the finding stays open, and the
    # tracker is no failed source over it.
    for broken in ("missing", None, [], [{"title": "no CVE id"}]):
        e.issues[0] = issue(1, "CVE-2026-0001", "foo", ["<1.2.1"], "1.2.0")
        e.write()
        e.check()
        assert e.find("foo")["state"] == "open"
        if broken == "missing":
            del e.issues[0]["suggestions"]
        else:
            e.issues[0]["suggestions"] = broken
        e.write()
        e.check()
        st = e.status()
        assert st["sources"]["nixpkgs tracker"]["ok"] is True, (broken, st["sources"]["nixpkgs tracker"])
        assert e.find("foo")["state"] == "open", f"suggestions {broken!r}: foo 1.2.0 is still installed"
    # A new issue without suggestions is no failure either.
    e.issues.append(issue(9, "CVE-2026-0009", "bash", ["<9"], "5.3"))
    e.issues[-1]["suggestions"] = None
    e.write()
    e.check()
    assert e.status()["sources"]["nixpkgs tracker"]["ok"] is True


def t_python_package_left_behind_by_the_default_interpreter(e):
    # python3Packages.foo is python3.13-foo, then the default moves to 3.14:
    # the 3.13 copy is still installed and still the issue's package.
    e.inventory.append("python3.13-foo-1.0")
    e.issues.append(issue(4, "CVE-2026-0004", "python3Packages.foo", ["<1.1"], "1.0"))
    e.kev.append(kev_entry("CVE-2026-0004", "Example", "Foo", "Example Foo Vulnerability"))
    e.put("pkg-nixos-26.05.json", packages(**{"python3Packages.foo": "python3.13-foo-1.0"}))
    e.write()
    e.check()
    assert e.find("python3.13-foo")["state"] == "open"
    e.put("pkg-nixos-26.05.json", packages(**{"python3Packages.foo": "python3.14-foo-1.1",
                                              "python314Packages.foo": "python3.14-foo-1.1"}))
    new_release(e, "nixos-26.05", "nixos-26.05-second")
    e.check()
    assert e.find("python3.13-foo")["state"] == "open", "the index moved on, python3.13-foo 1.0 did not"
    # Gone from the index altogether: still the installed copy.
    e.put("pkg-nixos-26.05.json", packages())
    new_release(e, "nixos-26.05", "nixos-26.05-third")
    e.check()
    assert e.find("python3.13-foo")["state"] == "open", "the attribute left the index, the package did not"


def t_python_package_named_otherwise_by_the_index(e):
    # The index names python3Packages.djangox_4 python3.13-djangox: when the
    # default moves to 3.14, the installed 3.13 copy is found by that name.
    e.inventory.append("python3.13-djangox-4.2")
    e.issues.append(issue(5, "CVE-2026-0006", "python3Packages.djangox_4", ["<4.3"], "4.2"))
    e.kev.append(kev_entry("CVE-2026-0006", "Example", "Djangox", "Example Djangox Vulnerability"))
    e.put("pkg-nixos-26.05.json", packages(**{"python3Packages.djangox_4": "python3.14-djangox-4.3"}))
    e.write()
    e.check()
    assert e.find("python3.13-djangox")["state"] == "open"


def t_wont_fix_is_still_vulnerable(e):
    # "W": no fix is coming, the installed version is as exploitable as before.
    e.issues[0]["status"] = "W"
    e.write()
    e.check()
    assert e.find("foo")["state"] == "open" and e.find("foo")["level"] == "critical"
    # And one that turns "W" later stays open.
    e2 = Env()
    try:
        e2.check()
        e2.issues[0]["status"] = "W"
        e2.write()
        e2.check()
        assert e2.find("foo")["state"] == "open"
        # "NA" (not affected) still closes it.
        e2.issues[0]["status"] = "NA"
        e2.write()
        e2.check()
        assert e2.find("foo")["state"] == "resolved"
    finally:
        e2.close()


def close_a_day_ago(e, pname, days):
    path = os.path.join(e.state, "findings.json")
    with open(path, encoding="utf-8") as fh:
        store = json.load(fh)
    for f in store["findings"].values():
        if f["pname"] == pname:
            assert f["state"] == "resolved", f["state"]
            f["resolved_at"] = stamp(-days)
    with open(path, "w") as fh:
        json.dump(store, fh)


def t_finding_back_after_a_day_is_told_again(e):
    e.check()
    foo = e.find("foo")
    assert any(foo["id"] in c for c in e.calls())
    e.inventory = [x for x in e.inventory if x != "foo-1.2.0"] + ["foo-1.2.1"]
    e.write()
    e.check()
    assert e.find("foo")["state"] == "resolved"
    assert "updated or removed" in e.find("foo")["events"][-1]["text"]
    # Back within the day (a run that missed it): not told twice.
    e.clear_calls()
    e.inventory = [x for x in e.inventory if x != "foo-1.2.1"] + ["foo-1.2.0"]
    e.write()
    e.check()
    assert e.find("foo")["state"] == "open"
    assert not any(foo["id"] in c for c in e.calls()), e.calls()
    # Closed for two days, then back (a rollback): told again.
    e.inventory = [x for x in e.inventory if x != "foo-1.2.0"] + ["foo-1.2.1"]
    e.write()
    e.check()
    close_a_day_ago(e, "foo", 2)
    e.clear_calls()
    e.inventory = [x for x in e.inventory if x != "foo-1.2.1"] + ["foo-1.2.0"]
    e.write()
    e.check()
    assert e.find("foo")["state"] == "open"
    assert any(foo["id"] in c for c in e.calls()), "a finding back after two days is told again"


def t_closing_says_whether_the_package_changed(e):
    e.check()
    e.issues[0]["suggestions"][0]["affected_products"][0]["version_constraints"] = [["affected", "<1.1"]]
    e.write()
    e.check()
    foo = e.find("foo")
    assert foo["state"] == "resolved"
    text = foo["events"][-1]["text"]
    assert "no longer matched" in text and "updated" not in text, text
    # The report's history says "Closed" and the reason beside it.
    e.run("html")
    with open(os.path.join(e.state, "report.html"), encoding="utf-8") as fh:
        html = fh.read()
    data = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))
    rows = next(x for x in data["findings"] if x["id"] == foo["id"])["history"]
    assert [(r["what"], r["note"], r["levels"]) for r in rows][-1] == \
        ("Closed", "no longer matched, the installed version is the same", []), rows


def t_leading_zeros_are_the_same_number(e):
    # 2026.01.04 is before 2026.1.10 (Nix compares them so).
    e.inventory.append("datepkg-2026.01.04")
    e.issues.append(issue(7, "CVE-2026-0007", "datepkg", ["<2026.1.10"], "2026.01.04"))
    e.kev.append(kev_entry("CVE-2026-0007", "Example", "Datepkg", "Example Datepkg Vulnerability"))
    e.write()
    e.check()
    f = e.find("datepkg")
    assert f["state"] == "open" and f["level"] == "critical", f


def t_release_candidate_kernel_is_not_the_release(e):
    # Fixed in 6.19: the running 6.19.0-rc3 is before it.
    rec = json.loads(json.dumps(KERNEL_RECORD))
    rec["containers"]["cna"]["affected"][1]["versions"] = [
        {"version": "0", "lessThan": "3.9", "status": "unaffected", "versionType": "semver"},
        {"version": "6.19", "lessThanOrEqual": "*", "status": "unaffected", "versionType": "original_commit_for_fix"},
    ]
    e.put("kernel-CVE-2026-9001.json", rec)
    e.check(kernel="6.19.0")
    assert not [f for f in e.findings() if f["pname"] == "linux"], "6.19 has the fix"
    e.check(kernel="6.19.0-rc3")
    k = e.find("linux")
    assert k["state"] == "open", k


def t_name_match_failing_for_days_is_no_full_check(e):
    # The last name-match result is a day old and today's scan fails (no
    # NVD here): still a full check, the scan runs every few days.
    name_match_world(e, [("namematch.json", 1, NM_HIT)])
    e.run("check", "--name-match", "now", "--quiet")
    st = e.status()
    assert st["sources"][NM_ROW]["ok"] is False
    assert st.get("last_success"), "one failed scan does not make a check incomplete"
    # A week old: the scan has failed for days, no full check.
    put_name_match(e, [("namematch.json", 7, NM_HIT)])
    before = st["last_success"]
    p = os.path.join(e.state, "status.json")
    with open(p, encoding="utf-8") as fh:
        st = json.load(fh)
    st["last_success"] = stamp(-2)
    with open(p, "w") as fh:
        json.dump(st, fh)
    e.run("check", "--name-match", "now", "--quiet")
    assert e.status()["last_success"] == stamp(-2), (before, e.status()["last_success"])
    # Dated in the future (the clock went back): not fresh either, and the
    # scan is due now rather than when the clock catches up.
    put_name_match(e, [("namematch.json", -5, NM_HIT)])
    with open(p, encoding="utf-8") as fh:
        st = json.load(fh)
    st["sources"][NM_ROW]["at"] = stamp(-3)
    with open(p, "w") as fh:
        json.dump(st, fh)
    e.run("check", "--name-match", "auto", "--quiet")
    st = e.status()
    assert st["last_success"] == stamp(-2)
    assert st["sources"][NM_ROW]["at"] > stamp(-1), ("the scan was not tried", st["sources"][NM_ROW])

def t_kev_whose_entries_cannot_be_read_is_no_catalogue(e):
    """A list of the usual length whose identifiers no longer read (a renamed
    field) once passed the size checks as a catalogue without entries: the
    kernel finding closed and foo fell from critical, in a full check."""
    e.check(kernel="6.18.30")
    assert e.find("foo")["level"] == "critical" and e.find("linux")["state"] == "open"
    e.kev = [{"cve_id" if k == "cveID" else k: v for k, v in x.items()} for x in e.kev]
    e.write()
    e.check(kernel="6.18.30", extra={"SEQNIX_TEST_NOW": stamp(0.01)})
    st = e.status()
    assert st["sources"]["KEV"]["ok"] is False, st["sources"]["KEV"]
    assert "can be read" in st["sources"]["KEV"]["error"], st["sources"]["KEV"]
    assert st["last_success"] < stamp(0.01), "a run with an unreadable KEV is no full check"
    assert e.find("foo")["level"] == "critical", "the copy kept still says foo is exploited"
    assert e.find("linux")["state"] == "open", "nothing closes on a catalogue that could not be read"
    # A first run, with no copy to compare with: the floor alone refuses it.
    os.unlink(os.path.join(e.state, "kev.json"))
    e.check(kernel="6.18.30", extra={"SEQNIX_TEST_NOW": stamp(0.02)})
    st = e.status()["sources"]["KEV"]
    assert st["ok"] is False and "can be read" in st["error"], ("a first run takes no catalogue without entries", st)


def t_kev_unchanged_is_not_downloaded_again(e):
    """KEV is asked whether it changed since the copy, with the server's own
    Last-Modified of that copy (never this machine's clock): a 304 keeps the
    copy, and the check is still full. A copy too old to trust is not kept."""
    e.check()
    assert not os.path.exists(os.path.join(e.fx, "since.log")), "no copy yet: a plain download"
    served = datetime.fromtimestamp(os.stat(os.path.join(e.fx, "kev.json")).st_mtime, timezone.utc)
    open(os.path.join(e.fx, "kev.json.304"), "w").close()
    e.kev.append(kev_entry("CVE-2026-0002", "Example", "Bar", "Example Bar Vulnerability", added=0))
    e.write()
    e.check()
    with open(os.path.join(e.fx, "since.log")) as f:
        asked = f.read().split("\n")[0]
    want = served.strftime("%a, %d %b %Y %H:%M:%S GMT")
    assert asked == "kev.json " + want, ("the server's own Last-Modified is sent back", asked, want)
    st = e.status()
    assert st["sources"]["KEV"]["ok"] and st.get("last_success"), st["sources"]["KEV"]
    assert e.find("bar")["level"] == "info", "not changed: the copy is used"
    os.remove(os.path.join(e.fx, "kev.json.304"))
    e.check()
    assert e.find("bar")["level"] == "critical", "changed: the new catalogue is read"
    # A copy released more than 21 days ago is not asked about: downloaded whole.
    open(os.path.join(e.fx, "kev.json.304"), "w").close()
    p = os.path.join(e.state, "kev.json")
    with open(p, encoding="utf-8") as f:
        kept = json.load(f)
    kept["released"] = stamp(-30)
    with open(p, "w") as f:
        json.dump(kept, f)
    os.remove(os.path.join(e.fx, "since.log"))
    e.check()
    assert not os.path.exists(os.path.join(e.fx, "since.log")), "a stale copy is never kept by a 304"
    assert e.status()["sources"]["KEV"]["ok"]


def t_epss_same_file_is_not_downloaded_again(e):
    """EPSS redirects to a file named by its day: while it leads to the file
    of the copy, and the copy covers every CVE wanted, it is not downloaded."""
    def scores_file(value):
        rows = [f"#model_version:v1,score_date:{stamp()}", "cve,epss,percentile"]
        rows += [f"CVE-2026-000{i},{value},0.10000" for i in range(1, 6)]
        with gzip.open(os.path.join(e.fx, "epss.csv.gz"), "wt") as f:
            f.write("\n".join(rows) + "\n")
    with open(os.path.join(e.fx, "epss.name"), "w") as f:
        f.write("epss_scores-2026-11-28.csv.gz")
    e.check()
    first = open(os.path.join(e.state, "epss.json")).read()
    scores_file("0.90000")
    e.check()
    assert open(os.path.join(e.state, "epss.json")).read() == first, "the same file: the copy is kept"
    assert e.status()["sources"]["EPSS"]["ok"]
    # Scores older than 7 days in the copy: downloaded, whatever the file.
    p = os.path.join(e.state, "epss.json")
    with open(p, encoding="utf-8") as f:
        kept = json.load(f)
    kept["score_date"] = stamp(-10)
    with open(p, "w") as f:
        json.dump(kept, f)
    e.check()
    assert "0.9" in open(p).read(), "a stale copy: downloaded"
    scores_file("0.00100")
    e.check()
    first = open(p).read()
    # A new CVE is wanted: the copy does not cover it, so it is downloaded.
    e.issues.append(issue(5, "CVE-2026-0005", "baz", ["<2.0"], "1.0"))
    e.write()
    scores_file("0.90000")
    e.check()
    assert "0.9" in open(os.path.join(e.state, "epss.json")).read(), "a CVE the copy lacks: downloaded"
    # The next day's file: downloaded.
    second = open(os.path.join(e.state, "epss.json")).read()
    scores_file("0.80000")
    with open(os.path.join(e.fx, "epss.name"), "w") as f:
        f.write("epss_scores-2026-11-29.csv.gz")
    e.check()
    assert open(os.path.join(e.state, "epss.json")).read() != second, "a new file: downloaded"


def t_epss_score_that_cannot_be_read_is_no_score(e):
    """A damaged score of a wanted CVE was skipped: bar fell from high to low
    while EPSS counted as read."""
    def scores(bar):
        with gzip.open(os.path.join(e.fx, "epss.csv.gz"), "wt") as f:
            f.write(f"#model_version:v1,score_date:{stamp()}\ncve,epss,percentile\n"
                    f"CVE-2026-0001,0.00100,0.10000\nCVE-2026-0002,{bar},0.99\n")
    scores("0.99")
    e.check()
    assert e.find("bar")["level"] == "high", e.find("bar")["level"]
    for bad in ["not-a-number", "7.5", "0.99,x"]:
        scores(bad)
        e.check()
        st = e.status()["sources"]["EPSS"]
        assert st["ok"] is False and "cannot be read" in st["error"], (bad, st)
        assert e.find("bar")["level"] == "high", (bad, "the scores kept still hold", e.find("bar")["level"])
    # A damaged row of a CVE nobody asked about costs nothing.
    with gzip.open(os.path.join(e.fx, "epss.csv.gz"), "wt") as f:
        f.write(f"#model_version:v1,score_date:{stamp()}\ncve,epss,percentile\n"
                f"CVE-2026-0002,0.99,0.99\nCVE-2020-0001,x,y\n")
    e.check()
    assert e.status()["sources"]["EPSS"]["ok"] is True


def t_tracker_constraint_that_cannot_be_read_is_no_answer(e):
    """A constraint of the wrong shape was dropped, and the readable "<1.0"
    next to it called foo 1.2.0 not affected: its critical finding closed."""
    e.check()
    assert e.find("foo")["state"] == "open"
    cons = e.issues[0]["suggestions"][0]["affected_products"][0]
    for odd in [{"lessThan": "2.0"}, None]:
        cons["version_constraints"] = [["affected", "<1.0"], ["affected", odd]]
        e.write()
        e.check()
        foo = e.find("foo")
        assert foo["state"] == "open", (odd, "an unreadable bound is no proof that 1.2.0 is fine")
        assert foo["confidence"] == "version-unknown" and foo["level"] == "high", (odd, foo["level"], foo["confidence"])
    with open(os.path.join(e.state, "issues.json"), encoding="utf-8") as f:
        kept = json.load(f)["issues"]["NIXPKGS-2026-0001"]["sug"][0]["ap"]
    assert kept == [["foo", [["affected", "<1.0"], ["affected", None]]]], kept
    # The readable "<1.0" is not the whole range: the CVE record is asked
    # for, and the project's own entry settles the version.
    assert "CVE-2026-0001" in records_copy(e)["records"], "the record of a list with an unreadable bound is asked for"
    e.put("cve-CVE-2026-0001.json", cve_record("CVE-2026-0001", [
        {"vendor": "Example", "product": "foo", "defaultStatus": "unaffected",
         "versions": [{"status": "affected", "version": "0", "lessThan": "1.3"}]}]))
    os.unlink(os.path.join(e.state, "cverecords.json"))  # asked again only after a week otherwise
    e.check()
    foo = e.find("foo")
    assert foo["state"] == "open" and foo["level"] == "critical", (foo["level"], foo["confidence"])


def t_json_with_too_many_values_is_refused(e):
    """8 MB of `0,` once grew past 256 MB while reading: a downloaded
    document holds at most a million values."""
    with open(os.path.join(e.fx, "kev.json"), encoding="utf-8") as f:
        doc = f.read()
    with open(os.path.join(e.fx, "kev.json"), "w", encoding="utf-8") as f:
        f.write('{"extra":[' + "0," * 1_000_000 + '0],' + doc[1:])
    e.check()
    st = e.status()["sources"]["KEV"]
    assert st["ok"] is False and "larger than this tool reads" in st["error"], st


def tracker_copy(e):
    with open(os.path.join(e.state, "issues.json"), encoding="utf-8") as f:
        return json.load(f)


def tracker_run(e, today, *, days=90, ok=True):
    """Return just this run's tracker requests, including failed ones."""
    before = len(requests_of(e))
    r = e.run("check", "--name-match", "skip", "--quiet", "--backfill-days", str(days),
              extra={"SEQNIX_TEST_NOW": stamp(today)})
    assert r.returncode == 0, r.stderr
    row = e.status()["sources"]["nixpkgs tracker"]
    assert row["ok"] == ok, row
    pages = []
    for url in requests_of(e)[before:]:
        if "tracker.security" in url:
            q = parse_qs(urlsplit(url).query, keep_blank_values=True)
            assert q["expand"] == ["suggestions"] and q["page_size"] == ["100"], url
            pages.append((int(q["page"][0]), q.get("changed_since", [None])[0]))
    return pages


def tracker_batch(n, age=1):
    return [{"code": f"NIXPKGS-2026-{10000 + i}", "created_at": stamp(-age - i / 1000)} for i in range(n)]


def t_tracker_first_walk_and_lost_checkpoint(e):
    e.issues.append(issue(4, "CVE-2026-0004", "curl", ["<9"], "8.0", created=-40))
    e.tracker(e.issues)
    assert tracker_run(e, 0, days=10) == [(1, None)]
    assert e.issues[-1]["code"] not in tracker_copy(e)["issues"]
    assert tracker_run(e, 0) == [(1, None)], "expanding the window needs its older issues"
    assert e.issues[-1]["code"] in tracker_copy(e)["issues"]
    cache = tracker_copy(e)
    del cache["watermark"]["changed_since"]
    with open(os.path.join(e.state, "issues.json"), "w") as f:
        json.dump(cache, f)
    assert tracker_run(e, 1) == [(1, None)], "the old format has no checkpoint"
    with open(os.path.join(e.state, "issues.json"), "w") as f:
        f.write("{")
    assert tracker_run(e, 2) == [(1, None)], "a broken copy needs the whole window"


def t_tracker_one_request_includes_new_and_changed_issues(e):
    old = [dict(it, updated_at=stamp(-2)) for it in e.issues]
    e.tracker(old)
    tracker_run(e, 0)
    since = stamp(-1 / 1440)
    assert tracker_run(e, 0.1) == [(1, since)], "even an empty delta is a single successful page"
    assert len(tracker_copy(e)["issues"]) == len(old)
    # A recorded event at the inclusive boundary leaves updated_at alone.
    old[0].update(event_at=since, github_issue={"state": "ISSUE_COMPLETED"})
    old[1]["title"] = "not in the delta"
    new = issue(4, "CVE-2026-0004", "curl", ["<9"], "8.0", created=0.2)
    e.tracker([new] + old, NOW + timedelta(hours=6))
    assert tracker_run(e, 0.25) == [(1, since)]
    copy = tracker_copy(e)["issues"]
    assert new["code"] in copy and copy[old[0]["code"]]["gh"]["state"] == "ISSUE_COMPLETED"
    assert copy[old[1]["code"]]["title"] != old[1]["title"], "the fixture must apply changed_since"


def t_tracker_checkpoint_uses_first_server_date(e):
    e.tracker(tracker_batch(101), NOW - timedelta(hours=2))
    with open(os.path.join(e.fx, "tracker-p2.date"), "w") as f:
        f.write(format_datetime(NOW + timedelta(minutes=3), usegmt=True))
    assert tracker_run(e, 0) == [(1, None), (2, None)]
    since = stamp(-121 / 1440)
    assert tracker_copy(e)["watermark"]["changed_since"] == since, "first server Date minus one minute"
    with open(os.path.join(e.fx, "tracker.date"), "w") as f:
        f.write("bad clock")
    assert tracker_run(e, 1, ok=False) == [(1, since)]
    assert tracker_copy(e)["watermark"]["changed_since"] == since, "no local fallback for a missing server clock"


def t_tracker_ten_pages_resume_and_stop_at_the_window(e):
    tracker_run(e, 0)
    since = stamp(-1 / 1440)
    batch = tracker_batch(3710)
    # The edge is inclusive, even in a different time zone.
    local = (NOW - timedelta(days=89)).astimezone(timezone(-timedelta(hours=3)))
    edge = {"code": "NIXPKGS-2026-9001", "created_at": local.isoformat(timespec="seconds")}
    outside = tracker_batch(200, age=90)
    for n, it in enumerate(outside):
        it["code"] = f"NIXPKGS-2026-{20000 + n}"
    e.tracker(batch + [edge] + outside, NOW + timedelta(days=1))
    # A later run reads the earlier run's last page again to find where it stopped.
    for day, page in [(1, 1), (2, 10), (3, 19), (4, 28)]:
        assert tracker_run(e, day, ok=False) == [(p, since) for p in range(page, page + 10)]
        assert tracker_copy(e)["watermark"]["changed_since"] == since
        assert not e.status()["sources_failed"], "reaching the page budget is regular catch-up"
        # New arrivals push already read issues down. The next delta will see them.
        e.tracker([dict(e.issues[0], created_at=stamp(1))] + batch + [edge] + outside, NOW + timedelta(days=day + 1))
    assert tracker_run(e, 5) == [(37, since), (38, since)], "page 38 crosses the original window edge"
    cache = tracker_copy(e)
    assert cache["watermark"]["changed_since"] == stamp(1 - 1 / 1440), "use the first run's start"
    assert all(it["code"] in cache["issues"] for it in batch + [edge]), "no gap at a page boundary"
    assert not any(it["code"] in cache["issues"] for it in outside)


def t_tracker_resumed_delta_rereads_where_it_stopped(e):
    """Between runs a deletion above the page boundary and an older issue
    edited below it keep the count, yet move a row onto the page already
    read. The later run reads that page again."""
    tracker_run(e, 0)
    since = stamp(-1 / 1440)
    batch = tracker_batch(1500)
    e.tracker(batch, NOW + timedelta(days=1))
    assert tracker_run(e, 1, ok=False) == [(p, since) for p in range(1, 11)]
    edited = {"code": "NIXPKGS-2026-30000", "created_at": stamp(-3)}
    e.tracker(batch[:5] + batch[6:] + [edited], NOW + timedelta(days=2))
    assert tracker_run(e, 2) == [(p, since) for p in range(10, 16)]
    copy = tracker_copy(e)
    assert batch[1000]["code"] in copy["issues"], "the row that slid onto page 10 is read"
    assert edited["code"] in copy["issues"] and copy["watermark"]["changed_since"] == stamp(1 - 1 / 1440)


def t_tracker_resumed_delta_restarts_when_its_last_issue_is_gone(e):
    tracker_run(e, 0)
    since = stamp(-1 / 1440)
    batch = tracker_batch(1500)
    e.tracker(batch, NOW + timedelta(days=1))
    assert tracker_run(e, 1, ok=False) == [(p, since) for p in range(1, 11)]
    # The last issue the earlier run read is gone: no proof of continuity.
    edited = {"code": "NIXPKGS-2026-30000", "created_at": stamp(-3)}
    e.tracker(batch[:999] + batch[1000:] + [edited], NOW + timedelta(days=2))
    assert tracker_run(e, 2, ok=False) == [(10, since), (11, since)]
    assert tracker_copy(e)["watermark"]["changed_since"] == since
    assert tracker_run(e, 3, ok=False) == [(p, since) for p in range(1, 11)], "start the delta again"


def t_tracker_page_error_keeps_the_checkpoint(e):
    tracker_run(e, 0)
    since = stamp(-1 / 1440)
    e.tracker(tracker_batch(250), NOW + timedelta(days=1))
    path = os.path.join(e.fx, "tracker-p2.status")
    with open(path, "w") as f:
        f.write("429")
    assert tracker_run(e, 1, ok=False) == [(1, since), (2, since)]
    assert tracker_copy(e)["watermark"]["changed_since"] == since
    assert e.status()["sources_failed"] and e.find("foo")["state"] == "open"
    os.unlink(path)
    e.tracker(tracker_batch(250), NOW + timedelta(days=2))
    assert tracker_run(e, 2) == [(1, since), (2, since), (3, since)], "retry the failed page with the original filter"
    assert tracker_copy(e)["watermark"]["changed_since"] == stamp(1 - 1 / 1440)


def t_tracker_partial_rebuild_closes_nothing(e):
    tracker_run(e, 0)
    with open(os.path.join(e.state, "issues.json"), "w") as f:
        f.write("{")
    e.tracker(tracker_batch(2001))
    for day, first in [(1, 1), (2, 11)]:
        assert tracker_run(e, day, ok=False) == [(p, None) for p in range(first, first + 10)]
        assert "changed_since" not in tracker_copy(e)["watermark"]
        assert e.find("foo")["state"] == "open", "a saved partial walk is still partial"
    assert tracker_run(e, 3) == [(21, None)]
    assert len(tracker_copy(e)["issues"]) == 2001 and e.find("foo")["state"] == "resolved"


def t_tracker_full_reconciliation(e):
    archive = dict(e.issues[-1], created_at=stamp(-80))
    e.tracker(e.issues[:2] + [archive])
    tracker_run(e, 0)
    # foo left, bar has lost its suggestions, the third issue has aged
    # out of the window. Only a completed full walk can drop foo.
    bar = dict(e.issues[1], suggestions=[], updated_at=stamp(-1))
    head = dict(e.issues[0], code="NIXPKGS-2026-4000", created_at=stamp(29), suggestions=[])
    e.tracker([head, bar], NOW + timedelta(days=29))
    assert tracker_run(e, 29) == [(1, stamp(-1 / 1440))], "the default interval is 30 days"
    assert e.find("foo")["state"] == "open"
    e.tracker([], NOW + timedelta(days=30))
    assert tracker_run(e, 30, ok=False) == [(1, None)], "an empty full list is a source failure"
    assert e.find("foo")["state"] == "open"
    e.tracker([head] + tracker_batch(1000) + [bar], NOW + timedelta(days=30))
    assert tracker_run(e, 30, ok=False) == [(p, None) for p in range(1, 11)]
    assert e.issues[0]["code"] in tracker_copy(e)["issues"] and e.find("foo")["state"] == "open"
    assert tracker_run(e, 31) == [(11, None)]
    copy = tracker_copy(e)["issues"]
    assert e.issues[0]["code"] not in copy and e.find("foo")["state"] == "resolved"
    assert archive["code"] in copy and copy[bar["code"]]["sug"] and e.find("bar")["state"] == "open"
    assert head["code"] in copy, "remember codes from every run of the full walk"
    assert tracker_run(e, 32) == [(1, stamp(30 - 1 / 1440))]


def t_tracker_shrinking_list_restarts_before_deleting(e):
    tracker_run(e, 0)
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "tracker_reconcile_days": 1})
    many = tracker_batch(1000) + e.issues
    e.tracker(many, NOW + timedelta(days=1))
    assert tracker_run(e, 1, ok=False) == [(p, None) for p in range(1, 11)]
    # A deletion pushes foo from page 11 onto the already read page 10.
    e.tracker(many[1:], NOW + timedelta(days=2))
    assert tracker_run(e, 2, ok=False) == [(11, None)]
    assert tracker_copy(e)["watermark"]["changed_since"] == stamp(-1 / 1440)
    assert e.find("foo")["state"] == "open", "a page shift is no evidence of deletion"
    assert tracker_run(e, 3, ok=False) == [(p, None) for p in range(1, 11)]
    assert tracker_run(e, 4) == [(11, None)]
    copy = tracker_copy(e)["issues"]
    assert many[0]["code"] not in copy and e.issues[0]["code"] in copy


def t_tracker_reconciliation_interval(e):
    e.put("config.json", {"channels": {"stable": "nixos-26.05"}, "tracker_reconcile_days": 7})
    tracker_run(e, 0)
    e.tracker([dict(it, updated_at=stamp(-2), title="corrected cache") for it in e.issues])
    assert tracker_run(e, 6) == [(1, stamp(-1 / 1440))]
    assert tracker_copy(e)["issues"][e.issues[0]["code"]]["title"] != "corrected cache"
    assert tracker_run(e, 7) == [(1, None)]
    assert tracker_copy(e)["issues"][e.issues[0]["code"]]["title"] == "corrected cache"


def t_tracker_unknown_range_is_no_answer(e):
    """A constraint of status "unknown" was skipped like "unaffected": with
    "<1.0" next to it, 1.2.0 inside the unknown range read as not affected."""
    e.issues[0]["suggestions"][0]["affected_products"][0]["version_constraints"] = [["affected", "<1.0"], ["unknown", ">=1.0"]]
    e.write()
    e.check()
    foo = e.find("foo")
    assert foo["state"] == "open" and foo["confidence"] == "version-unknown", (foo["state"], foo["confidence"])
    assert "CVE-2026-0001" in records_copy(e)["records"], "the record can settle what the tracker left open"


def t_partial_check_without_scores(e):
    os.rename(e.fx + "/epss.csv.gz", e.fx + "/scores.off")
    assert e.check(kernel="6.18.30").returncode == 0
    assert not e.status().get("last_success")
    assert e.find("foo")["level"] == e.find("linux")["level"] == "critical"
    assert "2 critical" in e.calls()[0]
    e.clear_calls()
    e.write()
    e.check(kernel="6.18.30")
    assert e.status()["last_success"] and not e.calls()


def t_partial_check_without_kev(e):
    os.rename(e.fx + "/kev.json", e.fx + "/no-kev")
    e.issues.append(issue(9, "CVE-2026-0123", "curl", ["<8.24.0"], "8.23.0"))
    e.tracker(e.issues)
    assert e.check().returncode == 0
    assert not e.status().get("last_success")
    assert not e.status()["sources"]["kernel"]["ok"]
    assert e.find("curl")["level"] == "high" and "curl" in e.calls()[0]
    e.clear_calls()
    e.write()
    e.check()
    assert e.find("foo")["level"] == "critical"
    assert len(e.calls()) == 1 and "curl" not in e.calls()[0]


def t_unreadable_nvd_record_with_invalid_kev_cache(e):
    env = nvd_world(e, [{"cve": {"id": "CVE-2026-1234", "metrics": {"cvssMetricV31": []}}}])
    os.makedirs(e.state, exist_ok=True)
    with open(e.state + "/kev.json", "w") as fh:
        json.dump({"entries": {}}, fh)
    os.rename(e.fx + "/kev.json", e.fx + "/no-kev")
    r = e.run("check", "--name-match", "now", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    row = e.status()["sources"]["name match (NVD)"]
    assert not row["ok"] and "without KEV" in row["error"], row


def t_bad_kev_cache_cannot_clear_findings(e):
    e.check(kernel="6.18.30")
    path = e.state + "/kev.json"
    with open(path) as f:
        copy = json.load(f)
    copy["entries"] = {}
    with open(path, "w") as f:
        json.dump(copy, f)
    os.rename(e.fx + "/kev.json", e.fx + "/no-kev")
    assert e.check(kernel="6.18.30").returncode == 0
    assert not e.status()["sources"]["KEV"]["ok"]
    assert e.find("linux")["state"] == "open"
    assert e.find("foo")["level"] == "critical"


def t_empty_kernel_record_is_read_again(e):
    e.check(kernel="6.18.30")
    path = e.state + "/kernel.json"
    with open(path) as f:
        copy = json.load(f)
    copy["records"]["CVE-2026-9001"] = {}
    with open(path, "w") as f:
        json.dump(copy, f)
    e.check(kernel="6.18.30")
    assert e.status()["sources"]["kernel"]["ok"]
    assert e.find("linux")["state"] == "open"
    copy["records"]["CVE-2026-9001"] = {"http": 200, "fetched": stamp(), "ranges": "broken"}
    with open(path, "w") as f:
        json.dump(copy, f)
    # An absent fixture means a valid 404 for another CNA. Here the
    # server returns a record we cannot use to repair the local copy.
    e.put("kernel-CVE-2026-9001.json", {"containers": {}})
    assert e.check(kernel="6.18.30").returncode == 0
    assert not e.status()["sources"]["kernel"]["ok"]
    assert e.find("linux")["state"] == "open"
    assert e.find("linux")["level"] == "critical"


def t_lost_channel_cannot_close_a_tracker_finding(e):
    e.put("config.json", {"channels": {"stable": "nixos-26.05", "edge": "nixos-unstable"}})
    e.put("pkg-nixos-unstable.json", packages(notfoo="foo-1.2.0"))
    e.issues[0] = issue(1, "CVE-2026-0001", "notfoo", ["<1.2.1"], "1.2.0")
    e.write()
    e.check()
    assert e.find("foo")["level"] == "critical"
    os.rename(e.fx + "/pkg-nixos-unstable.json", e.fx + "/missing")
    for name in os.listdir(e.root + "/cache/index"):
        if "unstable" in name:
            os.rename(e.root + "/cache/index/" + name, e.root + "/" + name)
    e.check()
    assert not e.status()["sources"]["channel index"]["ok"]
    assert e.status()["sources"]["name check"]["ok"]
    assert e.find("foo")["state"] == "open"


def t_exact_product_wins_over_partial_names(e):
    products = e.issues[0]["suggestions"][0]["affected_products"]
    products.append({"name": "foo server", "version_constraints": [["affected", "<1.2.8"]]})
    e.inventory[e.inventory.index("foo-1.2.0")] = "foo-1.2.2"
    e.write()
    e.check()
    assert not any(f["pname"] == "foo" for f in e.findings())


def t_unindexed_python_name_is_not_a_bare_package(e):
    e.issues[0] = issue(1, "CVE-2026-0001", "python3Packages.foo", ["<1.2.1"], "1.2.0")
    e.inventory.append("python3.13-foo-1.2.0")
    e.write()
    e.check()
    assert e.find("python3.13-foo")["level"] == "critical"
    assert not any(f["pname"] == "foo" for f in e.findings())


def t_record_needed_when_only_another_product_has_a_range(e):
    cve = "CVE-2026-0001"
    e.issues[0]["suggestions"][0]["affected_products"] = [
        {"name": "foo", "version_constraints": []},
        {"name": "other", "version_constraints": [["affected", "<3.0"]]}]
    e.put("cve-" + cve + ".json", cve_record(cve, [
        dict(product="foo", vendor="Example", defaultStatus="unaffected",
             versions=[dict(status="affected", version="1.0.0", versionType="semver", lessThan="1.2.0")])]))
    e.write()
    e.check()
    assert cve in records_copy(e)["records"]
    assert not any(f["pname"] == "foo" for f in e.findings())


def t_cvss_network_score_survives_other_vectors(e):
    e.issues.append(issue(9, "CVE-2026-0123", "curl", ["<8.24.0"], "8.23.0"))
    suggestion = e.issues[-1]["suggestions"][0]
    local = dict(base_score=9.3, vector_string="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    net = dict(base_score=9.3, vector_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N")
    for scores, expected in [([local, net], "high"), ([net, local], "high"),
                             ([local, dict(net, base_score=9.0)], "high"),
                             ([local, dict(net, base_score=8.8)], "watch")]:
        suggestion["metrics"] = scores
        e.write()
        e.check()
        assert e.find("curl")["level"] == expected, scores


def t_duplicate_suggestions_cannot_erase_an_affected_version(e):
    cve = "CVE-2026-0001"
    suggestions = e.issues[0]["suggestions"]
    suggestions.append(issue(7, cve, "foo", ["<1.1"], "1.2.0")["suggestions"][0])
    for _ in range(2):
        e.write()
        e.check()
        f = e.find("foo")
        assert f["state"] == "open" and f["level"] == "critical"
        assert [c["id"] for c in f["cves"]] == [cve]
        suggestions.reverse()


def t_kev_notification_names_its_trigger(e):
    cve = "CVE-2026-0123"
    e.issues[0]["suggestions"].append(issue(5, cve, "foo", [], "1.2.0")["suggestions"][0])
    e.kev[0]["cveID"] = cve
    e.write()
    e.check()
    assert cve in e.calls()[0] and "(KEV)" in e.calls()[0]
    assert e.find("foo")["confidence"] == "version-unknown"


def t_new_kev_in_same_issue_is_told_once(e):
    e.check(extra=SERVICE)
    user = as_user(e, "alice")
    assert len(told(e, user)) == 1
    cve = "CVE-2026-0123"
    e.issues[0]["suggestions"].append(issue(5, cve, "foo", ["<1.2.1"], "1.2.0")["suggestions"][0])
    e.kev.append(kev_entry(cve, "Example", "Foo", "Foo example"))
    e.write()
    e.check(extra=SERVICE)
    assert any(cve in call for call in told(e, user))
    assert told(e, user) == []


def t_new_kev_after_an_upgrade_of_the_local_history(e):
    e.check()
    e.clear_calls()
    path = e.state + "/findings.json"
    with open(path) as f:
        data = json.load(f)
    for finding in data["findings"].values():
        finding.pop("notified_kev", None)
    with open(path, "w") as f:
        json.dump(data, f)
    e.check()
    assert not e.calls(), "no replay of old alerts"
    cve = "CVE-2026-0123"
    e.issues[0]["suggestions"].append(issue(5, cve, "foo", ["<1.2.1"], "1.2.0")["suggestions"][0])
    e.kev.append(kev_entry(cve, "Example", "Foo", "Foo example"))
    e.write()
    e.check()
    e.check()
    assert len(e.calls()) == 1 and cve in e.calls()[0]


def t_edits_of_cached_issues_past_the_window(e):
    e.issues[0]["created_at"] = stamp(-89)
    e.issues.reverse()
    e.write()
    e.check()
    assert e.find("foo")["level"] == "critical"
    e.issues[-1].update(status="NA", updated_at=stamp(2))
    e.tracker(e.issues, NOW + timedelta(days=2))
    e.check(extra={"SEQNIX_TEST_NOW": stamp(2)})
    assert e.status()["sources"]["nixpkgs tracker"]["ok"]
    assert e.find("foo")["state"] == "resolved"


def put_drv(env, name, patches=""):
    path = os.path.join(env["SEQNIX_TEST_DERIVATIONS"], "a-" + name + ".drv")
    with open(path, "w") as fh:
        fh.write(f'Derive([("out","/nix/store/a-{name}","","")],[],[],"x","/b",[],[("name","{name}"),("patches","{patches}")])')
    return path


def scan_for(e, env, cve):
    r = e.run("check", "--name-match", "now", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    assert e.status()["sources"]["NVD ranges"]["ok"]
    return [f for f in e.findings() if f["state"] == "open" and any(c["id"] == cve for c in f["cves"])]


def t_exact_kev_rechecks_current_package(e):
    cve = "CVE-2026-0123"
    e.kev.append(kev_entry(cve, "OpenBSD", "OpenSSH", "OpenSSH test"))
    env = nvd_world(e, [nvd_merge(nvd_rec(cve, "openssh", version="10.6", update="p1"),
                                  nvd_rec(cve, "openssh", version="10.6", update="p2"))])
    old = put_drv(env, "openssh-10.6p1")
    e.write()
    first, = scan_for(e, env, cve)
    assert first["level"] == "critical"
    e.inventory[e.inventory.index("openssh-10.6p1")] = "openssh-10.6p2"
    os.remove(old)
    put_drv(env, "openssh-10.6p2")
    e.write()
    second, = scan_for(e, env, cve)
    assert second["level"] == "critical" and first["id"] == second["id"]
    assert second["installed"][0]["version"] == "10.6p2"


def t_exact_kev_range_beats_name_only_hint(e):
    cve = "CVE-2026-0123"
    e.kev.append(kev_entry(cve, "OpenBSD", "OpenSSH", "OpenSSH test"))
    env = nvd_world(e, [nvd_rec(cve, "openssh", end_excl="10.7")])
    e.write()
    for patch in ["", cve + ".patch"]:
        put_drv(env, "openssh-10.6p1", patch)
        f, = scan_for(e, env, cve)
        assert f["confidence"] == "nvd-range" and f["level"] == "critical"


def t_old_exact_kev_still_applies_to_old_build(e):
    cve = "CVE-2026-0123"
    e.kev.append(kev_entry(cve, "OpenBSD", "OpenSSH", "OpenSSH test", added=-60))
    e.write()
    f, = scan_for(e, nvd_world(e, [nvd_rec(cve, "openssh", end_excl="10.7")]), cve)
    assert f["level"] == "critical"


def t_tracker_exclusion_only_covers_its_own_product(e):
    cve = "CVE-2026-0123"
    e.issues.append(issue(9, cve, "foo", ["<1.2.0"], "1.2.0"))
    e.kev.append(kev_entry(cve, "OpenBSD", "OpenSSH", "OpenSSH test"))
    e.write()
    f, = scan_for(e, nvd_world(e, [nvd_rec(cve, "openssh", end_excl="10.7")]), cve)
    assert f["pname"] == "openssh" and f["level"] == "critical"


def t_multiword_product_name(e):
    cve = "CVE-2026-0123"
    e.inventory.append("sample-app-1.0")
    env = nvd_world(e, [nvd_rec(cve, "sample_app", end_excl="2.0")])
    put_drv(env, "sample-app-1.0")
    e.kev.append(kev_entry(cve, "Example", "Sample App", "Example"))
    e.write()
    f, = scan_for(e, env, cve)
    assert f["pname"] == "sample-app"


def t_older_channel_is_not_an_update(e):
    e.issues[0]["suggestions"][0]["affected_products"][0]["version_constraints"] = [
        ["affected", "==>= 1.2.0, < 1.4.0"]]
    e.put("pkg-nixos-26.05.json", packages(foo="foo-1.1.9"))
    e.write()
    e.check()
    assert "an update fixes it" not in e.run("list").stdout


def t_hypothetical_backdoor_without_classifier_is_unconfirmed(e):
    # Without a classifier answer the built-in pattern's hit is "possible
    # malicious code, not confirmed" (high), whatever the phrasing: a local
    # cut of one hypothetical phrasing is no measured bound.
    s = e.issues[1]["suggestions"][0]
    for title in (
        "An attacker could install a backdoor on the target server",
        "Allows an attacker to install a backdoor",
    ):
        s["title"] = title
        e.write()
        e.check()
        f = e.find("bar")
        assert (f["level"], f["type"]) == ("high", "malicious-unconfirmed"), (title, f["level"], f["type"])


def t_whole_old_kev_guards_the_download_and_still_raises(e):
    """A kept KEV older than 21 days was dropped whole: a catalogue that shrank
    by half was then taken as good (no count to compare with), and with the
    server down a package in KEV was judged as if KEV had no entry for it."""
    e.kev += [kev_entry(f"CVE-2025-{1000 + i}", "Example", f"Other{i}", "Example Vulnerability") for i in range(8)]
    e.kev.append(kev_entry("CVE-2026-0123", "Example", "Curl", "Example Curl Vulnerability"))
    e.write()
    e.check()
    assert e.status()["sources"]["KEV"]["ok"]
    full_check = e.status()["last_success"]
    path = e.state + "/kev.json"
    with open(path) as f:
        copy = json.load(f)
    copy["released"] = stamp(-22)
    with open(path, "w") as f:
        json.dump(copy, f)
    full = e.kev
    e.kev = full[:5]
    e.write()
    e.check()
    row = e.status()["sources"]["KEV"]
    assert not row["ok"] and "shrank" in row["error"], row
    e.kev = full
    e.write()
    os.rename(e.fx + "/kev.json", e.fx + "/no-kev")
    e.issues.append(issue(9, "CVE-2026-0123", "curl", ["<8.24.0"], "8.23.0"))
    e.tracker(e.issues)
    assert e.check().returncode == 0
    assert not e.status()["sources"]["KEV"]["ok"]
    assert e.status()["last_success"] == full_check, "no full check"
    curl = [f for f in e.findings() if f["pname"] == "curl" and f["source"] == "tracker"]
    assert [(f["level"], f["type"]) for f in curl] == [("critical", "exploited")], curl


def t_lost_kev_keeps_the_reason_at_the_same_level(e):
    """With KEV gone the finding kept only a lower level: at the same level
    (another reason took over) the KEV entry was dropped from the finding, and
    the next change of text lowered it to low."""
    e.issues[0]["suggestions"][0]["affected_products"][0]["version_constraints"] = []
    e.write()
    e.check()
    f = e.find("foo")
    assert (f["level"], f["type"]) == ("high", "exploited-unconfirmed"), (f["level"], f["type"])
    os.remove(e.state + "/kev.json")
    os.rename(e.fx + "/kev.json", e.fx + "/no-kev")
    for title in ["This release contains a backdoor", "Example issue"]:
        e.issues[0]["suggestions"][0]["title"] = title
        e.tracker(e.issues)
        assert e.check().returncode == 0
        assert not e.status()["sources"]["KEV"]["ok"]
        f = e.find("foo")
        assert (f["level"], f["type"]) == ("high", "exploited-unconfirmed"), (title, f["level"], f["type"])
        assert any(c["kev"] for c in f["cves"]), title


def epss_scores(e, **scores):
    rows = [f"#model_version:v1,score_date:{stamp()}", "cve,epss,percentile"]
    rows += [f"{cve.replace('_', '-')},{v},0.90000" for cve, v in scores.items()]
    with gzip.open(os.path.join(e.fx, "epss.csv.gz"), "wt") as f:
        f.write("\n".join(rows) + "\n")


def t_epss_copy_without_its_scores_is_damaged(e):
    """A copy whose scores were lost read as "no CVE has a score": the same
    day's file was not downloaded again and bar fell from high to low."""
    with open(os.path.join(e.fx, "epss.name"), "w") as f:
        f.write("epss_scores-2026-11-28.csv.gz")
    epss_scores(e, CVE_2026_0001="0.00100", CVE_2026_0002="0.50000")
    e.check()
    assert e.find("bar")["level"] == "high"
    path = e.state + "/epss.json"
    with open(path) as f:
        copy = json.load(f)
    copy["scores"] = {}
    with open(path, "w") as f:
        json.dump(copy, f)
    e.check()
    assert e.status()["sources"]["EPSS"]["ok"]
    assert e.find("bar")["level"] == "high", "downloaded again"
    with open(path, "w") as f:
        json.dump(copy, f)
    os.rename(e.fx + "/epss.csv.gz", e.fx + "/no-epss")
    e.check()
    assert not e.status()["sources"]["EPSS"]["ok"]
    f = e.find("bar")
    assert (f["level"], f["type"]) == ("high", "likely"), "the score of the open finding holds while EPSS is missing"


def t_kept_epss_score_does_not_raise(e):
    """While EPSS is missing the score kept from the open finding holds the
    CVE where it was: a version newly found affected must not turn an old
    score into a new high."""
    bar = e.issues[1]["suggestions"][0]["affected_products"][0]
    bar["version_constraints"] = []
    e.write()
    epss_scores(e, CVE_2026_0001="0.00100", CVE_2026_0002="0.50000")
    e.check()
    f = e.find("bar")
    assert (f["level"], f["type"]) == ("watch", "likely"), (f["level"], f["type"])
    os.remove(e.state + "/epss.json")
    os.rename(e.fx + "/epss.csv.gz", e.fx + "/no-epss")
    bar["version_constraints"] = [["affected", "<2.0"]]
    e.tracker(e.issues)
    # Twice: the second run reads the row the first wrote, with the kept
    # score beside the new verdict.
    for run in range(2):
        e.check()
        assert not e.status()["sources"]["EPSS"]["ok"]
        f = e.find("bar")
        assert (f["level"], f["type"]) == ("watch", "likely"), (run, f["level"], f["type"])
    assert not any("bar" in c for c in e.calls())


def t_tracker_list_of_exact_versions_is_either(e):
    """Audit example 9: "==1.2.0, 1.2.2" was read as both at once, so no
    version could be affected."""
    e.issues[0]["suggestions"][0]["affected_products"][0]["version_constraints"] = [["affected", "==1.2.0, 1.2.2"]]
    e.write()
    e.check()
    f = e.find("foo")
    assert (f["level"], f["confidence"]) == ("critical", "confirmed"), (f["level"], f["confidence"])
    e.inventory[e.inventory.index("foo-1.2.0")] = "foo-1.2.1"
    e.write()
    e.check()
    f = e.find("foo")
    assert (f["state"], f["level"], f["confidence"]) == ("open", "high", "version-unknown"), (f["state"], f["level"], f["confidence"])


def t_snapshot_version_is_not_compared_with_releases(e):
    """Audit example 36: "0-unstable-2026-12-12" is a git snapshot, not
    a release below 1.2.1."""
    e.inventory[e.inventory.index("foo-1.2.0")] = "foo-0-unstable-2026-12-12"
    e.write()
    e.check()
    f = e.find("foo")
    assert (f["level"], f["confidence"]) == ("high", "version-unknown"), (f["level"], f["confidence"])


def t_cve_record_series_and_changes(e):
    """Audit examples 19 and 30: an unaffected range from 1.0.0 up to the
    series 1.4.* covers 1.2.0, and a range with change points is read, not
    left unknown."""
    cve = "CVE-2026-0001"
    e.issues[0]["suggestions"][0]["affected_products"][0]["version_constraints"] = []
    e.write()
    e.put("cve-" + cve + ".json", cve_record(cve, [dict(
        product="foo", vendor="Example", defaultStatus="affected",
        versions=[dict(status="unaffected", version="1.0.0", versionType="semver", lessThan="1.4.*")])]))
    e.check()
    assert not any(f["pname"] == "foo" and f["state"] == "open" for f in e.findings())
    os.unlink(os.path.join(e.state, "cverecords.json"))
    e.put("cve-" + cve + ".json", cve_record(cve, [dict(
        product="foo", vendor="Example", defaultStatus="unaffected",
        versions=[dict(status="affected", version="1.0.0", versionType="semver", lessThan="1.4.0",
                       changes=[dict(at="1.3.0", status="unaffected")])])]))
    e.check()
    f = e.find("foo")
    assert (f["state"], f["level"], f["confidence"]) == ("open", "critical", "record-range"), (f["state"], f["level"], f["confidence"])


def t_records_kept_unreadable_by_an_older_build_are_asked_again(e):
    """A record kept with an entry an older build could not read (change
    points) was read again only at its next refresh, a week or a month later."""
    cve = "CVE-2026-0001"
    e.issues[0]["suggestions"][0]["affected_products"][0]["version_constraints"] = []
    e.write()
    e.put("cve-" + cve + ".json", cve_record(cve, [dict(
        product="foo", vendor="Example", defaultStatus="unaffected",
        versions=[dict(status="affected", version="1.0.0", versionType="semver", lessThan="1.4.0",
                       changes=[dict(at="1.3.0", status="unaffected")])])]))
    e.check()
    assert e.find("foo")["confidence"] == "record-range"
    # As an older build kept it: the entry unreadable, no list of records
    # to ask for again.
    copy = records_copy(e)
    entry = copy["records"][cve]["entries"][0]
    entry[3], entry[4] = False, []
    del copy["requeue"]
    with open(os.path.join(e.state, "cverecords.json"), "w") as fh:
        json.dump(copy, fh)
    e.check()
    assert e.find("foo")["confidence"] == "record-range", e.find("foo")["confidence"]
    assert records_copy(e)["requeue"] == []


def t_old_kev_does_not_lower_an_exact_kev_range(e):
    """With only an old KEV copy the NVD ranges of KEV's CVEs were not read,
    and the exact OpenSSH finding fell from critical to a manual check."""
    e.kev += [kev_entry("CVE-2026-0008", "OpenBSD", "OpenSSH", "OpenSSH Example", added=0)]
    env = nvd_world(e, [nvd_rec("CVE-2026-0008", "openssh", version="10.6", update="p1")])
    e.write()
    r = e.run("check", "--name-match", "now", "--quiet", extra=env)
    assert r.returncode == 0, r.stderr
    key = lambda: [f for f in e.findings() if f["key"] == "K:CVE-2026-0008"][0]
    assert (key()["level"], key()["confidence"]) == ("critical", "nvd-range"), key()
    path = e.state + "/kev.json"
    with open(path) as fh:
        copy = json.load(fh)
    copy["released"] = stamp(-22)
    with open(path, "w") as fh:
        json.dump(copy, fh)
    os.rename(e.fx + "/kev.json", e.fx + "/no-kev")
    assert e.run("check", "--quiet", extra=env).returncode == 0
    assert not e.status()["sources"]["KEV"]["ok"]
    f = key()
    assert (f["state"], f["level"], f["confidence"]) == ("open", "critical", "nvd-range"), (f["level"], f["confidence"], [x["text"] for x in f["events"]])
    # Read for the old copy's CVEs, not only held: the ranges are there.
    row = e.status()["sources"]["NVD ranges"]
    assert "records with versions: 1," in row["detail"] + row["error"], row


def t_kept_epss_cap_follows_the_finding_down(e):
    """The cap of a kept score stayed where the first run without EPSS put
    it: after a run that lowered the CVE, the old score raised it again."""
    bar = e.issues[1]["suggestions"][0]["affected_products"][0]
    epss_scores(e, CVE_2026_0001="0.00100", CVE_2026_0002="0.50000")
    e.check()
    assert (e.find("bar")["level"], e.find("bar")["type"]) == ("high", "likely")
    os.remove(e.state + "/epss.json")
    os.rename(e.fx + "/epss.csv.gz", e.fx + "/no-epss")
    for constraints, want in [([], ("watch", "likely")), ([["affected", "<2.0"]], ("watch", "likely"))]:
        bar["version_constraints"] = constraints
        e.tracker(e.issues)
        e.check()
        f = e.find("bar")
        assert (f["level"], f["type"]) == want, (constraints, f["level"], f["type"])


def main():
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("t_") and callable(f)]
    only = [n for n in os.environ.get("SEQNIX_TEST_ONLY", "").split(",") if n]  # run these scenarios only
    unknown = set(only) - {n for n, _ in tests}
    if unknown:
        print(f"no such scenario: {', '.join(sorted(unknown))}")
        return 1
    if only:
        tests = [(n, f) for n, f in tests if n in only]
    failed = 0
    for name, fn in tests:
        env = Env()
        try:
            fn(env)
            print(f"ok    {name}")
        except AssertionError as err:
            failed += 1
            print(f"FAIL  {name}: {err}")
        except Exception as err:  # a crash in a scenario is a failure with a different face
            failed += 1
            print(f"ERROR {name}: {type(err).__name__}: {err}")
        finally:
            env.close()
    print(f"\n{len(tests) - failed} of {len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
