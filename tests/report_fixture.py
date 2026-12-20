#!/usr/bin/env python3
"""A made-up state directory for looking at the report: every kind of
finding, every level and state, several versions with and without users and services,
long names, a hostile title. No real data: package names, CVE numbers and
programs are invented or generic.

Run: python3 -I tests/report_fixture.py <state dir> [now as 2026-11-14T12:00:00Z]
The report is then built with SEQNIX_STATE=<state dir> SEQNIX_TEST_NOW=<now>
seqnix html (see `just report-shot`).
"""

import json
import os
import sys
from datetime import datetime, timedelta, timezone

OUT = sys.argv[1]
NOW = datetime.strptime(sys.argv[2], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if len(sys.argv) > 2 \
    else datetime(2026, 11, 14, 12, tzinfo=timezone.utc)


def at(days=0, hours=0):
    return (NOW + timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


STABLE = "nixos-26.05.14234.f1e5c356f35d"
UNSTABLE = "nixos-26.11pre1117658.d4f25a3e5620"
ROOTS = ["booted", "current"]
PROGRAMS = ["mail-client", "chat-desktop", "video-player", "code-editor", "photo-tool", "music-player",
            "office-suite", "file-manager", "terminal", "notes", "torrent", "pdf-viewer", "maps", "camera",
            "screen-recorder", "backup-tool"]

findings = {}
next_id = [1]
# The level ids of the files and the words people see (findings.rs level_word).
WORD = {"watch": "medium", "info": "low"}


def finding(key, level, ftype, pname, *, source="tracker", state="open", title="", installed, cves=(),
            confidence="confirmed", fix=None, users=None, version_users=None, events=None, age=3, **extra):
    fid = f"SQ-{next_id[0]:04d}"
    next_id[0] += 1
    f = {
        "id": fid, "key": key, "state": state, "first_seen": at(-age),
        "events": events or [{"at": at(-age), "text": f"found, level: {WORD.get(level, level)}"}],
        "notified_level": level if level in ("critical", "high") else None,
        "notified_at": at(-age) if level in ("critical", "high") else None,
        "source": source, "type": ftype, "level": level, "pname": pname, "title": title,
        "installed": installed, "cves": list(cves), "confidence": confidence, "refs": {},
        "fix": fix or {}, "last_seen": at(-0.2), "roots_present": ROOTS, "needs_reboot": False, "built_fixed": False,
    }
    if source == "tracker":
        n = 3000 + next_id[0]
        f["refs"] = {"code": f"NIXPKGS-2026-{n}", "gh": 570000 + n, "gh_state": "ISSUE_OPENED", "gh_seen": at(-1),
                     "created": at(-age - 2)}
        f["attrs"] = [pname]
    if users is not None:
        f["users"] = users
    if version_users is not None:
        f["version_users"] = version_users
    if state == "resolved":
        f["resolved_at"] = at(-1)
    f.update(extra)
    findings[key] = f
    return f


def row(version, verdict, pname=None, roots=ROOTS):
    r = {"version": version, "verdict": verdict, "roots": roots}
    if pname:
        r["pname"] = pname
    return r


def cve(n, *, kev=None, epss=None, cvss=None, verdict="affected", title="Example vulnerability"):
    return {"id": f"CVE-2026-{n}", "verdict": verdict, "mal": False, "mal_maybe": False,
            "kev": {"added": kev, "ransom": False} if kev else None,
            "epss": epss, "cvss": cvss, "title": title}


# The update wait of 3 days (delayed.rs): the release each channel had
# then, as the findings store it.
STABLE_OLD = "nixos-26.05.13936.ac588ef1c914"
UNSTABLE_OLD = "nixos-26.11pre1116004.0c9e1d7f2b3a"


def releases(stable_new, stable_old, unstable_new=None, unstable_old=None):
    def part(release, published, rows):
        if rows in ("none", "unknown"):
            return {rows: True}
        return {"release": release, "published": published, "rows": [list(r) for r in rows]}
    out = {"stable": {"days": 3, "newest": part(STABLE, at(-2), stable_new), "delayed": part(STABLE_OLD, at(-6), stable_old)}}
    if unstable_new is not None:
        out["unstable"] = {"days": 3, "newest": part(UNSTABLE, at(-1), unstable_new),
                           "delayed": part(UNSTABLE_OLD, at(-4), unstable_old)}
    return out


def fix(*rows, unstable=None):
    out = {"stable": {"release": STABLE, "rows": [list(r) for r in rows]}}
    out["unstable"] = {"release": UNSTABLE, "rows": [list(r) for r in (unstable or rows)]}
    return out


NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOCAL = "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L"

# Critical: two versions installed, only the older one affected, users on both.
finding("T:NIXPKGS-2026-3162:libcompress", "critical", "exploited", "libcompress",
        title="Out-of-bounds write in the libcompress decoder",
        installed=[row("1.2.0", "affected"), row("1.2.1", "unaffected")],
        cves=[cve(111497, kev=at(-18)[:10], epss=[0.82641, 0.99673], cvss=[9.2, "CRITICAL", NET])],
        fix=fix(("libcompress", "1.2.1", "unaffected")),
        users=["chat-desktop", "code-editor", "mail-client"],
        version_users={"libcompress 1.2.0": ["chat-desktop", "code-editor", "mail-client"],
                       "libcompress 1.2.1": ["music-player", "photo-tool", "torrent", "video-player"]},
        services=["web-ui.service"],
        version_services={"libcompress 1.2.0": ["web-ui.service"], "libcompress 1.2.1": []},
        exposure={"gens": 34, "of": 34, "unread": 0, "skipped": 0, "first": 710, "last": 743,
                  "since": at(-27)[:10], "until": at(0)[:10], "oldest_kept": 710},
        # A history that changed is drawn as a table, its levels as badges.
        events=[{"at": at(-6), "text": "found, level: high"},
                {"at": at(-5), "text": "no longer found (package updated or removed)"},
                {"at": at(-4), "text": "found again"},
                {"at": at(-2), "text": "level raised: high → critical"}],
        releases=releases([("libcompress", "1.2.1", "unaffected")], [("libcompress", "1.2.0", "affected")],
                          [("libcompress", "1.2.1", "unaffected")], [("libcompress", "1.2.1", "unaffected")]),
        # The affected copy comes from the unstable pin only (pins.rs).
        pins={"lock_newer": False, "labels": {
            "stable": {"release": STABLE_OLD, "rows": [["libcompress", "1.2.1", "unaffected"]]},
            "unstable": {"release": "nixos-26.11pre1110000.1234567890ab", "rows": [["libcompress", "1.2.0", "affected"]]}}})

# Critical: malicious code, one version, system-wide.
finding("T:NIXPKGS-2026-3170:xz-like", "critical", "malicious", "archiver",
        title="Backdoor in the release tarball of archiver 5.8.2",
        installed=[row("5.8.2", "affected")],
        cves=[cve(120001, epss=[0.31, 0.97], cvss=[10.0, "CRITICAL", NET])],
        fix=fix(("archiver", "5.8.3", "unaffected"), unstable=[("archiver", "5.8.3", "unaffected")]),
        users="system-wide", version_users={"archiver 5.8.2": "system-wide"})

# High: a program family exploited, nine members, versions not confirmed.
members = [("web-browser", "156.0.8078.73"), ("code-editor", "1.142.0"), ("app-runtime", "42.11.14"),
           ("app-runtime", "42.11.18"), ("chat-desktop", "7.2.3"), ("video-player", "0.25.3"),
           ("web-engine", "6.11.2"), ("browser-two", "1.97.59"), ("notes", "3.4.0")]
finding("K:CVE-2026-125350", "high", "advisory", "Browser engine", source="kev-family",
        title="Browser engine use-after-free vulnerability",
        installed=[row(v, "unknown", pname=p) for p, v in members],
        cves=[{"id": "CVE-2026-125350", "verdict": "unknown", "kev": {"added": at(-4)[:10], "ransom": False},
               "epss": None, "cvss": None, "title": "Browser engine use-after-free vulnerability"}],
        confidence="manual", family="browser engine", members=sorted({p for p, _ in members}),
        fix=fix(("web-browser", "157.0.8103.78", "newer"), ("app-runtime", "43.8.7", "newer"),
                ("chat-desktop", "7.2.3", "same"), ("video-player", "0.25.3-unstable-2026-10-24", "other")))

# High: exploited, version not confirmed, one package.
finding("K:CVE-2026-123158", "high", "advisory", "secure-shell", source="kev-family",
        title="Secure shell unexpected return value vulnerability",
        installed=[row("10.6p1", "unknown", pname="secure-shell")],
        cves=[{"id": "CVE-2026-123158", "verdict": "unknown", "kev": {"added": at(-5)[:10], "ransom": True},
               "epss": None, "cvss": None, "title": "Secure shell unexpected return value vulnerability"}],
        confidence="manual", family="secure-shell", members=["secure-shell"],
        fix=fix(("secure-shell", "10.6p1", "same")))

# High: the kernel.
finding("L:CVE-2026-9001", "high", "kernel", "linux", source="kernel",
        title="Kernel privilege escalation in a network driver",
        installed=[row("6.18.59", "affected", roots=["booted"]), row("6.18.61", "unaffected", roots=["current"])],
        cves=[cve(9001, kev=at(-2)[:10], cvss=[7.8, "HIGH", LOCAL])], confidence="kernel-record",
        kernel_fixed="6.18.60", needs_reboot=True,
        releases=releases([("linux_6_18", "6.18.61", "unaffected")], [("linux_6_18", "6.18.59", "affected")]))

# Watch: three versions, one unknown; many fix rows in the channels.
finding("T:NIXPKGS-2026-3443:tls-library", "watch", "frontline", "tls-library",
        title="Infinite loop in message encryption with a degenerate curve",
        installed=[row("1.1.1w", "affected"), row("3.5.9", "affected"), row("3.6.5", "unknown")],
        cves=[cve(107496, epss=[0.00127, 0.02405])],
        fix=fix(("tls-library", "3.6.5", "unknown"), ("tls-library_1_1", "1.1.1w", "affected"),
                ("tls-library_3", "3.0.22", "affected"), ("tls-library_3_5", "3.5.9", "affected"),
                ("tls-library_4_0", "4.0.3", "affected"), ("tls-library_4_1", "4.1.0", "affected"),
                unstable=[("tls-library", "3.5.9", "affected"), ("tls-library_4_1", "4.1.0", "affected")]),
        users=PROGRAMS + ["calendar", "contacts"],
        version_users={"tls-library 1.1.1w": ["backup-tool"], "tls-library 3.5.9": PROGRAMS,
                       "tls-library 3.6.5": ["calendar", "contacts"]})

# Watch: several CVEs, an update fixes it. Two lines of the package
# installed, the channels offer more (the update wait shows only the two),
# and unstable's default moves to a newer line within the wait.
LINES_OLD = [("media-plugins", "1.26.12", "unaffected"), ("media-plugins_1_22", "1.22.5", "affected"),
             ("media-plugins_1_24", "1.24.9", "affected"), ("media-plugins_1_26", "1.26.12", "unaffected")]
LINES_NEW = [("media-plugins", "1.26.12", "unaffected"), ("media-plugins_1_22", "1.22.5", "affected"),
             ("media-plugins_1_24", "1.24.10", "unaffected"), ("media-plugins_1_26", "1.26.12", "unaffected")]
LINES_UNSTABLE = [("media-plugins", "1.28.1", "unaffected"), ("media-plugins_1_22", "1.22.5", "affected"),
                  ("media-plugins_1_24", "1.24.10", "unaffected"), ("media-plugins_1_26", "1.26.12", "unaffected"),
                  ("media-plugins_1_28", "1.28.1", "unaffected")]
finding("T:NIXPKGS-2026-3405:media-plugins", "watch", "frontline", "media-plugins",
        title="Several memory errors in media demuxers",
        installed=[row("1.24.9", "affected"), row("1.26.11", "affected")],
        cves=[cve(73471, epss=[0.004, 0.6]), cve(73472), cve(73473)],
        fix=fix(("media-plugins", "1.26.12", "unaffected")),
        users=["video-player", "music-player", "camera", "screen-recorder", "maps"],
        version_users={"media-plugins 1.24.9": ["camera", "maps"],
                       "media-plugins 1.26.11": ["music-player", "screen-recorder", "video-player"]},
        releases=releases(LINES_NEW, LINES_OLD, LINES_UNSTABLE, LINES_NEW))

# Watch: insecure mark of nixpkgs.
finding("I:app-runtime:42.11.18", "watch", "insecure", "app-runtime", source="nixpkgs-insecure",
        installed=[row("42.11.14", "unaffected"), row("42.11.18", "affected")], confidence="nixpkgs-mark")

# High: likely exploited (EPSS), no fix in the channels yet.
finding("T:NIXPKGS-2026-3301:sync-tool", "high", "likely", "sync-tool",
        title="Remote path traversal in the sync daemon",
        installed=[row("3.5.0", "affected")],
        cves=[cve(119741, epss=[0.41, 0.985], cvss=[8.1, "HIGH", NET])],
        fix=fix(("sync-tool", "3.5.0", "affected")),
        # Only a background service runs it.
        users=[], version_users={"sync-tool 3.5.0": []},
        services=["sync-daemon.service"], version_services={"sync-tool 3.5.0": ["sync-daemon.service"]})

# A name match (NVD).
finding("V:CVE-2019-0005:old-parser", "info", "name-match", "old-parser", source="name-match",
        installed=[row("0.9.1", "unknown")], cves=[cve(5, verdict="unknown")], confidence="name-match",
        users=["office-suite"], version_users={"old-parser 0.9.1": ["office-suite"]})

# Info findings, a few.
for i, (p, v) in enumerate([("font-renderer", "2.13.3"), ("image-codec", "3.1.0"), ("json-tool", "1.7.1"),
                            ("archive-lib", "3.8.1"), ("terminal-lib", "6.5")]):
    finding(f"T:NIXPKGS-2026-32{i:02d}:{p}", "info", "other", p, title=f"Denial of service in {p}",
            installed=[row(v, "affected")], cves=[cve(115319 + i, epss=[0.001, 0.009], cvss=[2.5, "LOW", LOCAL])],
            fix=fix((p, v, "affected"), unstable=[(p, v + ".1", "unaffected")]), age=10 + i)

# Closed and ignored ones.
finding("T:NIXPKGS-2026-3100:image-viewer", "high", "likely", "image-viewer", state="resolved",
        title="Heap overflow in the image viewer", installed=[row("2.0.1", "affected")],
        cves=[cve(100001, epss=[0.3, 0.97])], age=20,
        events=[{"at": at(-20), "text": "found, level: high"}, {"at": at(-1), "text": "no longer found (package updated or removed)"}])
ign = finding("T:NIXPKGS-2026-3120:print-server", "watch", "frontline", "print-server",
              title="Print server crash on a crafted job", installed=[row("2.4.14", "affected")],
              cves=[cve(100020)], age=15, users=["office-suite"],
              version_users={"print-server 2.4.14": ["office-suite"]})

# A hostile title: must stay text.
finding("T:NIXPKGS-2026-3999:evil", "info", "other", "evil-pkg",
        title="\u001b[31mRED‮</script><img src=x onerror=alert(1)> `rm -rf` <b>bold</b>",
        installed=[row("1.0", "affected")], cves=[cve(999999)])

# High: an engine family with one program here (last, so the numbers of the
# screenshots stay). The row names the engine, never the program alone: it
# once read as a finding about that program.
finding("K:CVE-2026-125991", "high", "advisory", "WebKit engine", source="kev-family",
        title="WebKit type confusion vulnerability",
        installed=[row("49.3", "unknown", pname="mail-client")],
        cves=[{"id": "CVE-2026-125991", "verdict": "unknown", "kev": {"added": at(-2)[:10], "ransom": False},
               "epss": None, "cvss": None, "title": "WebKit type confusion vulnerability"}],
        confidence="manual", family="WebKit engine", members=["mail-client"],
        fix=fix(("mail-client", "49.3", "same")))

os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "findings.json"), "w", encoding="utf-8") as f:
    json.dump({"next_id": next_id[0], "findings": findings}, f)
with open(os.path.join(OUT, "ignore.json"), "w", encoding="utf-8") as f:
    json.dump({ign["id"]: {"key": ign["key"], "level": ign["level"], "reason": "not exposed here", "at": at(-2)}}, f)
src = {}
for name, detail in [("system", "packages: 2011, kernel: 6.18.59"),
                     ("nixpkgs tracker", "issues: 1064, complete since 2026-08-14, pages requested: 5"),
                     ("wording check", "texts judged: 366, asked today: 7"), ("KEV", "released 2026-11-14, entries: 1781"),
                     ("name match (NVD)", "last run 2026-11-14, name matches: 96"), ("EPSS", "scores from 2026-11-14"),
                     ("channel index", f"stable: {STABLE}, unstable: {UNSTABLE}"),
                     ("kernel", "KEV entries about the kernel: 37"), ("name check", "test packages were found")]:
    src[name] = {"ok": True, "at": at(-0.2), "detail": detail, "error": "", "fails": 0, "ok_at": at(-0.2)}
if os.environ.get("FAILED_SOURCE"):
    src["EPSS"] = {"ok": False, "at": at(-0.2), "detail": "scores from 2026-11-08", "error": "the server did not answer",
                   "fails": 2, "ok_at": at(-2)}
    # A row the settings fix: the report links it to the settings page.
    src["settings"] = {"ok": False, "at": at(-0.2), "detail": "", "fails": 1, "ok_at": "",
                       "error": "config.json: channels: nixos-typo is not a channel name"}
status = {"installed_at": at(-30), "last_attempt": at(-0.2), "last_success": at(-0.2), "finished": at(-0.19),
          "schema": 1, "sources": src, "notes": {"attrs": [3797, 224], "kernel_legacy": 25, "name_match_dropped": 0},
          "kernel": {"booted": "6.18.59", "current": "6.18.61"},
          "pins": {"stable": {"channel": "nixos-26.05", "rev": "6f06d204d8f2", "date": "2026-10-31"}},
          # The releases of each label side by side (check.rs release_table).
          "releases": {"stable": {"channel": "nixos-26.05", "newest": STABLE, "days": 3, "lagged": STABLE,
                                  "pinned": "nixos-26.05.13164.6f06d204d8f2"},
                       "unstable": {"channel": "nixos-unstable", "newest": UNSTABLE, "days": 3,
                                    "lagged": "nixos-26.11pre1116004.0c9e1d7f2b3a"}}}
with open(os.path.join(OUT, "status.json"), "w", encoding="utf-8") as f:
    json.dump(status, f)
print(f"{len(findings)} findings written to {OUT}")
