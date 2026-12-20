#!/usr/bin/env python3
"""The report and the settings page, run in a real browser: every page the
tool writes is opened in headless chromium, every finding and every program
is opened, every button pressed, in light and in dark, and any script error,
unhandled rejection, console error or refusal of the page's own policy (CSP,
Trusted Types) fails the run. A page that throws shows nothing, and nothing
else here runs its script: the scenarios only read the HTML, so a stray quote
in report.js once passed all of them.

The settings page also runs its own self-test (#selftest: the samples of
settings.rs through the page's checks), and must report every sample.

A browser that cannot be started, or a page that never loads, is a failure
too, never a pass: no browser means nothing was looked at.

Run: python3 -I tests/page_check.py
  SEQNIX_TEST_TOOL  the seqnix binary (required)
  SEQNIX_CHROMIUM   the browser (default: chromium on PATH)
Offline: every host name resolves to nothing. Work files go to $TMPDIR.
"""
import json, os, re, select, shlex, shutil, signal, subprocess, sys, tempfile, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.environ.get("SEQNIX_TEST_TOOL") or sys.exit("page_check: set SEQNIX_TEST_TOOL to the seqnix binary")
BROWSER = os.environ.get("SEQNIX_CHROMIUM") or shutil.which("chromium") or sys.exit("page_check: no chromium (set SEQNIX_CHROMIUM): the pages were not looked at")
NOW = "2026-11-14T12:00:00Z"
WORK = tempfile.mkdtemp(prefix="page-check-", dir=os.environ.get("TMPDIR") or None)


def drop_old_work():
    """A failed run keeps its folder to be looked at, and says where. The
    folders of runs more than a day old go: they piled up unseen."""
    parent = os.path.dirname(WORK)
    for name in os.listdir(parent):
        path = os.path.join(parent, name)
        if name.startswith("page-check-") and path != WORK and os.path.isdir(path) and not os.path.islink(path):
            try:
                if time.time() - os.lstat(path).st_mtime > 86400:
                    shutil.rmtree(path, ignore_errors=True)
            except OSError:
                pass


drop_old_work()


def run(args, **env):
    e = {k: v for k, v in os.environ.items() if not k.startswith("SEQNIX_")}
    e.update(TZ="UTC", HOME=os.path.join(WORK, "home"), SEQNIX_TEST_NOW=NOW, **env)
    r = subprocess.run(args, env=e, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if r.returncode:
        sys.exit("page_check: %s failed: %s" % (" ".join(args), r.stderr.strip()))


def report(name, fixture, settings=None, **env):
    state = os.path.join(WORK, name)
    if fixture:
        run([sys.executable, "-I", os.path.join(HERE, "report_fixture.py"), state, NOW], **env)
    else:
        os.makedirs(state)
    cfg = os.path.join(WORK, name + ".json")
    with open(cfg, "w") as f:
        json.dump(settings or {}, f)
    run([TOOL, "html"], SEQNIX_STATE=state, SEQNIX_CACHE=os.path.join(WORK, "cache"), SEQNIX_CONFIG=cfg)
    return os.path.join(state, "report.html")


def settings(name, cfg):
    state = os.path.join(WORK, name)
    os.makedirs(state)
    path = ""
    if cfg is not None:
        path = os.path.join(WORK, name + ".json")
        with open(path, "w") as f:
            json.dump(cfg, f)
    run([TOOL, "settings"], SEQNIX_STATE=state, SEQNIX_CACHE=os.path.join(WORK, "cache"), SEQNIX_CONFIG=path)
    return os.path.join(state, "settings.html")


DEMO_NOW = "2026-11-29T16:00:00Z"
DEMO_KEPT = os.path.join(HERE, "..", "docs", "demo.html")


def demo_page():
    """The website's demo report (docs/demo.html), built again from
    tests/demo_fixture.py as `just demo-page` builds it: it must be the
    committed file byte for byte, or a change of the report would ship an old
    demo."""
    state = os.path.join(WORK, "demo")
    cfg = os.path.join(WORK, "demo.json")
    with open(cfg, "w") as f:
        f.write("{}\n")
    e = {k: v for k, v in os.environ.items() if not k.startswith("SEQNIX_")}
    e.update(TZ="UTC", HOME=os.path.join(WORK, "home"))
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "demo_fixture.py"), state], env=e, check=True, stdout=subprocess.DEVNULL)
    e.update(SEQNIX_STATE=state, SEQNIX_CACHE=os.path.join(WORK, "demo-cache"), SEQNIX_CONFIG=cfg,
             SEQNIX_TEST_NOW=DEMO_NOW, SEQNIX_TEST_DEMO="1")
    r = subprocess.run([TOOL, "html"], env=e, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if r.returncode:
        sys.exit("page_check: the demo report failed: %s" % r.stderr.strip())
    path = os.path.join(state, "report.html")
    try:
        with open(DEMO_KEPT, "rb") as f:
            kept = f.read()
    except OSError:
        kept = None
    with open(path, "rb") as f:
        same = f.read() == kept
    if not same:
        failures.append("docs/demo.html is not the demo report of this build: write it again with just demo-page")
    print("%-34s %s" % ("demo page", "as kept in docs/demo.html" if same else "differs"))
    return path


# What the demo must show, and what it must not: its banner, the real cases
# (both criticals, the reboot, the pin advice, EPSS of that day), no stale
# warning a week later, no link for a made-up CVE and none to a channel the
# package search no longer has.
DEMO_SHOWS = """(function () {
  var D = JSON.parse(document.getElementById('data').textContent), t = document.body.innerText, bad = [];
  var open = D.findings.filter(function (f) { return f.state === 'open'; });
  function count(l) { return open.filter(function (f) { return f.level === l; }).length; }
  if (!D.demo) bad.push('not built as a demo');
  if (count('critical') !== 2 || count('high') !== 2) bad.push('levels: ' + count('critical') + ' critical, ' + count('high') + ' high');
  if (count('watch') + count('info') < 10) bad.push('only ' + (count('watch') + count('info')) + ' medium and low');
  if (t.indexOf('A demo on a made-up machine') < 0) bad.push('no demo banner');
  var cves = open.map(function (f) { return f.cve; }).join(' ');
  ['CVE-2026-111497', 'CVE-2026-123158', 'CVE-2026-125350'].forEach(function (w) { if (cves.indexOf(w) < 0) bad.push('no open finding of ' + w); });
  // The real tracker issues link to the tracker, the made-up ones nowhere.
  var hrefs = [].concat.apply([], D.findings.map(function (f) { return (f.links || []).map(function (l) { return l[1]; }); }));
  if (hrefs.indexOf('https://tracker.security.nixos.org/issues/NIXPKGS-2026-3162') < 0) bad.push('no link to the tracker issue of brotli');
  if (hrefs.some(function (u) { return /NIXPKGS-2099/.test(u); })) bad.push('a link for a made-up tracker issue');
  if (document.querySelector('.banner')) bad.push('a warning banner: ' + document.querySelector('.banner').textContent);
  if (document.querySelector('a[href*="CVE-2099"]')) bad.push('a link for a made-up CVE');
  if (document.querySelector('a[href*="channel=nixos-"]')) bad.push('a link to a channel of the package search');
  return bad;
})()"""


def web_page():
    """The website's page (`settings --web`), as the release publishes it."""
    out = os.path.join(WORK, "web")
    os.makedirs(out)
    path = os.path.join(out, "index.html")
    with open(path, "wb") as f:
        f.write(subprocess.run([TOOL, "settings", "--web"], check=True, capture_output=True,
                               env=dict(os.environ, SEQNIX_STATE=out, SEQNIX_CACHE=out)).stdout)
    return path


def gh(rev=None, ref=None, owner="NixOS", repo="nixpkgs", when=1763380800):
    node = {"original": {"type": "github", "owner": owner, "repo": repo}, "locked": {"lastModified": when}}
    if ref:
        node["original"]["ref"] = ref
    return node


# Lock files the tool reads and the website's page reads in the browser
# (settings.js lockFromJson, a port of settings.rs lock_file_state): both
# must show the same inputs, notes and result. Each one is a case the port
# could get wrong.
LOCKS = {
    # A configuration's own: the system's nixpkgs is nixpkgs_2 (the root
    # node, never the node name), a follows path, a project of one's own,
    # a frozen pin without a branch and a date past the year 9999.
    "real": {"version": 7, "root": "root", "nodes": {
        "root": {"inputs": {"nixpkgs": "nixpkgs_2", "nixpkgs-unstable": "nixpkgs-unstable", "home-manager": "home-manager",
                            "tools": "tools", "pinned": "pinned", "nixpkgs-old": "nixpkgs", "hm-pkgs": ["home-manager", "nixpkgs"]}},
        "nixpkgs_2": gh(ref="nixos-26.05"), "nixpkgs-unstable": gh(ref="nixos-unstable", when=1763899200),
        "home-manager": dict(gh(owner="nix-community", repo="home-manager", ref="release-26.05"), inputs={"nixpkgs": ["nixpkgs"]}),
        "tools": {"original": {"type": "git", "url": "file:///home/x/tools"}, "locked": {"lastModified": 1760000000}},
        "pinned": gh(when=400000000000), "nixpkgs": gh(ref="nixos-25.11", when=1760000000)}},
    # Names an object of JavaScript has by itself, a follows loop that spends
    # the budget, a missing node, and more nixpkgs inputs than the page lists.
    "tricky": {"version": 7, "root": "root", "nodes": dict(
        {"root": {"inputs": dict({"constructor": "toString", "__proto__": "n1", "a": "a", "loop": ["a", "x"], "gone": "nowhere"},
                                 **{"p%02d" % i: "n%d" % i for i in range(1, 45)})},
         "toString": gh(ref="nixos-unstable"), "a": {"inputs": {"x": ["a", "x"]}}},
        **{"n%d" % i: gh(ref="nixos-26.05") for i in range(1, 45)})},
    # Names to clean and cut, dates as text, before the year 1000 and as a
    # fraction, a root that names no node.
    "edges": {"version": 7, "root": "root", "nodes": {
        "root": {"inputs": {"a\u0007very  long\tname " + "x" * 70: "n1", "text-date": "n2", "early": "n3", "fraction": "n4", "nowhere": "zz"}},
        "n1": gh(ref="nixos-26.05​"), "n2": gh(ref="nixos-unstable", when="1763380800"),
        "n3": gh(ref="nixos-26.05", when=-40000000000), "n4": gh(ref="nixos-26.05", when=1763380800.5)}},
    "noroot": {"version": 7, "nodes": {"root": {"inputs": {"nixpkgs": "n"}}, "n": gh(ref="nixos-26.05")}},
    # More inputs than the page reads (1000): the rest is counted.
    "many": {"version": 7, "root": "root", "nodes": dict(
        {"root": {"inputs": {"in%04d" % i: "n" for i in range(1005)}}}, n=gh(ref="nixos-26.05"))},
    # Not a lock file: no nodes, nested past what the reader takes, and a
    # byte order mark in front.
    "nonodes": {"version": 7},
    "deep": {"version": 7, "nodes": {}, "x": json.loads("[" * 200 + "]" * 200)},
    "bom": "bom",
}


def lock_parity(b):
    """The tool's page and the website's page on the same lock files."""
    out = os.path.join(WORK, "locks")
    os.makedirs(out)
    read = """(function () {
  var t = document.getElementById('target-hm'); t.click();
  var info = document.getElementById('lock-info').textContent, notes = document.getElementById('lock-notes').textContent;
  var fill = document.getElementById('fill-lock-inputs');
  if (!fill.hidden) fill.click();
  return [info, notes, document.getElementById('lock-notes').textContent, document.getElementById('out').textContent];
})()"""
    for name, lock in LOCKS.items():
        path = os.path.join(out, name + ".lock")
        with open(path, "wb") as f:
            if lock == "bom":
                f.write(b"\xef\xbb\xbf" + json.dumps(LOCKS["real"]).encode())
            else:
                f.write(json.dumps(lock).encode())
        tool = settings("s-lock-" + name, {"lock_file": path})
        b.open("file://" + tool, False)
        want = b.eval(read)
        b.open("file://" + web, False)
        b.eval("(function () { var f = document.getElementById('lock_file'); f.value = %s; f.dispatchEvent(new Event('input')); })()" % json.dumps(path))
        doc = b.call("DOM.getDocument", {}, True)["root"]["nodeId"]
        node = b.call("DOM.querySelector", {"nodeId": doc, "selector": "#lock-pick"}, True)["nodeId"]
        b.call("DOM.setFileInputFiles", {"nodeId": node, "files": [path]}, True)
        end = time.time() + 10
        while not b.eval("document.getElementById('lock-info').textContent") and time.time() < end:
            time.sleep(0.05)
        got = b.eval(read)
        probs = b.problems()
        if got != want or probs or not want[0]:
            failures.append("lock file %s: the website's page shows %r, the tool's %r %s" % (name, got, want, "; ".join(probs)))
        print("%-34s %s" % ("lock file " + name, "errors" if got != want or probs else "same on both pages"))


SNIPPETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "snippets")


def page_snippets(b):
    """What the website's page writes for home-manager and for the NixOS
    module on settings that use most of its fields, kept in tests/snippets/:
    the flake check `snippets` evaluates those files with the modules, so a
    result that would not build fails there. A difference here fails until
    the files are written again (SEQNIX_UPDATE_SNIPPETS=1)."""
    fill = """(function (target) {
  function val(id, v) { var e = document.getElementById(id); e.value = v; e.dispatchEvent(new Event(e.tagName === 'SELECT' ? 'change' : 'input')); }
  function rows(name, list) {
    list.forEach(function (r) {
      document.getElementById('add-' + name).click();
      var all = document.getElementById('add-' + name).closest('.rows').querySelectorAll('.row2');
      var inputs = all[all.length - 1].querySelectorAll('input');
      inputs[0].value = r[0]; inputs[0].dispatchEvent(new Event('input'));
      inputs[1].value = r[1]; inputs[1].dispatchEvent(new Event('input'));
    });
  }
  document.getElementById('target-' + target).click();
  rows('channels', [['stable', 'nixos-26.05'], ['unstable', 'nixos-unstable']]);
  val('lock_file', '/home/alice/nixos-config/flake.lock');
  rows('lock_inputs', [['stable', 'nixpkgs'], ['unstable', 'nixpkgs-unstable']]);
  val('update_delay_days', '3');
  val('tracker_reconcile_days', '7');
  val('hints-update', 'nix flake update && nixos-rebuild switch');
  document.getElementById('nvd').click();
  document.getElementById('strict_privacy').click();
  document.getElementById('report-level-medium').click();
  val('classifier-provider', 'gemini');
  val('classifier-key_file', '/etc/seqnix/classifier.key');
  val('interval', '6h');
  if (target === 'nixos') val('failure_notifications', 'wheel');
  return [document.getElementById('out').textContent, document.querySelector('.msg.all').textContent];
})(%s)"""
    update = os.environ.get("SEQNIX_UPDATE_SNIPPETS") == "1"
    for target in ("hm", "nixos"):
        b.open("file://" + web, False)
        text, problems = b.eval(fill % json.dumps(target))
        probs = b.problems()
        if problems or probs:
            failures.append("page result for %s: the page says %r %s" % (target, problems, "; ".join(probs)))
        path = os.path.join(SNIPPETS, "page-%s.nix" % target)
        # A whole Nix file: a module made of the block the page writes.
        text = "# The settings page's result for %s, written by tests/page_check.py (just snippets)\n{\n%s}\n" % (target, text)
        if update:
            with open(path, "w") as f:
                f.write(text)
        try:
            with open(path) as f:
                kept = f.read()
        except OSError:
            kept = None
        same = kept == text
        if not same:
            failures.append("page result for %s differs from tests/snippets/page-%s.nix (write it again: just snippets):\n%s" % (target, target, text))
        print("%-34s %s" % ("page result " + target, "as kept in tests/snippets" if same else "differs"))


def try_command(b):
    """The website's command to try seqnix without installing it, run in the
    shells it is written for with a stand-in nix: the settings file it writes
    must be the page's own JSON (a hint with quotes, a dollar and a backslash
    included), then one check and the report from the flake. Its cleanup
    removes the two folders and the settings file, and nothing next to them."""
    fill = """(function () {
  function val(id, v) { var e = document.getElementById(id); e.value = v; e.dispatchEvent(new Event('input')); }
  document.getElementById('add-channels').click();
  var inputs = document.getElementById('add-channels').closest('.rows').querySelectorAll('.row2 input');
  inputs[0].value = 'stable'; inputs[0].dispatchEvent(new Event('input'));
  inputs[1].value = 'nixos-26.05'; inputs[1].dispatchEvent(new Event('input'));
  val('hints-update', %s);
  val('tracker_reconcile_days', '14');
  document.getElementById('target-json').click();
  var json = document.getElementById('out').textContent;
  document.getElementById('target-try').click();
  return [json, document.getElementById('out').textContent, document.getElementById('out-clean').textContent,
    document.getElementById('out-clean').closest('div').hidden, document.querySelector('.msg.all').textContent];
})()"""
    hint = "echo 'quoted' \"$HOME\" \\ done"
    b.open("file://" + web, False)
    want, cmd, clean, hidden, problems = b.eval(fill % json.dumps(hint))
    probs = b.problems() + ([problems] if problems else []) + (["the cleanup is hidden on the try tab"] if hidden else [])
    if json.loads(want).get("tracker_reconcile_days") != 14:
        probs.append("the tracker interval did not reach the settings")
    if json.loads(want).get("hints", {}).get("update") != hint:
        probs.append("the hint with quotes did not reach the settings: %r" % want)
    for shell in [s for s in ("bash", "zsh", "dash") if shutil.which(s)]:
        home = os.path.join(WORK, "try-" + shell)
        os.makedirs(home)
        log = os.path.join(home, "nix.log")
        # nix as a function of the shell, never a program found on PATH: a
        # shell that sets PATH by itself (zsh reads /etc/zshenv whatever its
        # options, and NixOS sets PATH there) would run the real nix, a
        # whole check from GitHub.
        stub = 'nix() { { printf "%%s\\n" "$*"; cat "$SEQNIX_CONFIG"; } >> %s; }\n' % shlex.quote(log)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "TMPDIR": home}
        r = subprocess.run([shell, "-c", stub + cmd], env=env, capture_output=True, text=True, timeout=30)
        try:
            with open(log) as f:
                lines = f.read().splitlines()
        except OSError:
            lines = []
        calls = [l for l in lines if l.startswith("--extra-experimental-features")]
        configs = [l for l in lines if l.startswith("{")]
        if r.returncode != 0 or calls != [
                "--extra-experimental-features nix-command flakes run github:ikskoder/seqnix -- check --backfill-days 10",
                "--extra-experimental-features nix-command flakes run github:ikskoder/seqnix -- html --open"]:
            probs.append("%s: the command ran %r (exit %s, %s)" % (shell, calls, r.returncode, r.stderr.strip()[:300]))
        if len(configs) != 2 or any(json.loads(c) != json.loads(want) for c in configs):
            probs.append("%s: the settings file is not the page's JSON: %r" % (shell, configs))
        # The cleanup: both folders and the settings file, the neighbours stay.
        for d in (".local/state/seqnix", ".cache/seqnix", ".local/state/other", ".cache/other"):
            os.makedirs(os.path.join(home, d, "x"))
        r = subprocess.run([shell, "-c", clean], env=env, capture_output=True, text=True, timeout=30)
        left = [d for d in (".local/state/seqnix", ".cache/seqnix", "seqnix-try.json") if os.path.lexists(os.path.join(home, d))]
        kept = [d for d in (".local/state/other", ".cache/other") if os.path.isdir(os.path.join(home, d, "x"))]
        if r.returncode != 0 or left or len(kept) != 2:
            probs.append("%s: the cleanup left %r and kept %r (exit %s)" % (shell, left, kept, r.returncode))
    if probs:
        failures.append("try command: " + "; ".join(probs))
    print("%-34s %s" % ("try command", "errors" if probs else "runs, writes the page's JSON, cleans up"))


def readme_snippets():
    """The nix blocks of README.md, each as a whole Nix file in
    tests/snippets/ (readme-N-<kind>.nix) for the flake check `snippets`,
    which evaluates them with the modules: an example that no longer builds
    fails there. A README block that differs from its file fails here until
    the files are written again (just snippets)."""
    readme = os.path.join(os.path.dirname(SNIPPETS), "..", "README.md")
    with open(readme, encoding="utf-8") as f:
        parts = f.read().split("```")
    blocks = [p[len("nix\n"):] for i, p in enumerate(parts) if i % 2 == 1 and p.startswith("nix\n")]
    want = {}
    for n, text in enumerate(blocks, 1):
        if text.startswith("inputs.seqnix"):
            kind, body = "input", "{\n" + text + "}\n"
        elif "homeManagerModules" in text:
            kind, body = "hm", "inputs:\n" + text
        elif "nixosModules" in text:
            kind, body = "nixos", "inputs:\n" + text
        elif text.startswith("services.seqnix"):
            kind, body = "part", "{\n" + text + "}\n"
        else:
            failures.append("README.md nix block %d is of a kind the snippet check does not know: teach readme_snippets() and nix/snippet-check.nix" % n)
            continue
        want["readme-%d-%s.nix" % (n, kind)] = "# README.md, nix block %d, written by tests/page_check.py (just snippets)\n%s" % (n, body)
    have = {name for name in os.listdir(SNIPPETS) if name.startswith("readme-")}
    if os.environ.get("SEQNIX_UPDATE_SNIPPETS") == "1":
        for name in have - set(want):
            os.remove(os.path.join(SNIPPETS, name))
        for name, body in want.items():
            with open(os.path.join(SNIPPETS, name), "w") as f:
                f.write(body)
        have = set(want)
    stale = sorted(have ^ set(want))
    for name in sorted(set(want) & have):
        with open(os.path.join(SNIPPETS, name)) as f:
            if f.read() != want[name]:
                stale.append(name)
    if stale or len(want) < 5:
        failures.append("README.md nix blocks and tests/snippets/ differ (%s): write them again with just snippets" % (", ".join(stale) or "fewer than 5 blocks"))
    print("%-34s %s" % ("README nix blocks", "%d as kept in tests/snippets" % len(want) if not stale else "differ"))


class Browser:
    """One headless chromium on the DevTools pipe (fd 3 in, fd 4 out)."""

    def __init__(self):
        cr, self.w = os.pipe()
        self.r, cw = os.pipe()
        self.prof = os.path.join(WORK, "profile")
        args = [BROWSER, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
                "--no-default-browser-check", "--disable-background-networking", "--disable-component-update",
                "--disable-sync", "--disable-breakpad", "--host-resolver-rules=MAP * ~NOTFOUND",
                "--user-data-dir=" + self.prof, "--remote-debugging-pipe", "--window-size=1280,1000"]
        cmd = "exec %s about:blank 3<&%d 4>&%d" % (" ".join(shlex.quote(a) for a in args), cr, cw)
        # Its own process group, so closing it takes its helpers too.
        self.p = subprocess.Popen(["sh", "-c", cmd], pass_fds=(cr, cw), stdout=subprocess.DEVNULL,
                                  stderr=open(os.path.join(WORK, "chromium.log"), "w"), start_new_session=True)
        os.close(cr)
        os.close(cw)
        self.buf, self.n, self.events = b"", 0, []
        t = self.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        self.s = self.call("Target.attachToTarget", {"targetId": t, "flatten": True})["sessionId"]
        for domain in ("Page", "Runtime", "Log"):
            self.call(domain + ".enable", None, True)
        # Every page starts without the choices a page before it kept (the
        # light or dark choice lives in local storage).
        self.call("Page.addScriptToEvaluateOnNewDocument", {"source": "try { localStorage.clear(); } catch (e) {}"}, True)

    def gone(self, what):
        # The log dies with the build directory of a nix build: its last
        # lines go to the build log (the font noise left out).
        try:
            with open(os.path.join(WORK, "chromium.log"), errors="replace") as f:
                lines = [l for l in f.read().splitlines() if "harfbuzz" not in l]
        except OSError:
            lines = ["(no log)"]
        sys.exit("page_check: chromium %s, its log ends:\n%s" % (what, "\n".join(l[:300] for l in lines[-15:])))

    def read(self):
        # A browser that stops answering fails the run instead of hanging it.
        end = time.time() + 60
        while b"\0" not in self.buf:
            if not select.select([self.r], [], [], max(0, end - time.time()))[0]:
                self.gone("did not answer within a minute")
            chunk = os.read(self.r, 1 << 20)
            if not chunk:
                self.gone("closed the pipe")
            self.buf += chunk
        raw, self.buf = self.buf.split(b"\0", 1)
        return json.loads(raw)

    def call(self, method, params=None, session=False, tolerate=False):
        self.n += 1
        msg = {"id": self.n, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = self.s
        os.write(self.w, json.dumps(msg).encode() + b"\0")
        while True:
            m = self.read()
            if m.get("id") == self.n:
                if "error" in m:
                    if tolerate:
                        return {}
                    sys.exit("page_check: %s: %s" % (method, m["error"]))
                return m["result"]
            if "method" in m:
                self.events.append(m)

    def wait(self, method, seconds=15):
        """Until the event comes; the events read meanwhile are kept."""
        end = time.time() + seconds
        while time.time() < end:
            for i, m in enumerate(self.events):
                if m.get("method") == method:
                    del self.events[i]
                    return
            # A page being torn down may refuse this one: only a way to read events.
            self.call("Runtime.evaluate", {"expression": "0"}, True, tolerate=True)
            time.sleep(0.05)
        sys.exit("page_check: no %s within %d s" % (method, seconds))

    def eval(self, js):
        r = self.call("Runtime.evaluate", {"expression": js, "returnByValue": True, "awaitPromise": True}, True)
        if "exceptionDetails" in r:
            sys.exit("page_check: the check's own script failed: %s %s" % (r["exceptionDetails"].get("text"), (r["exceptionDetails"].get("exception") or {}).get("description")))
        return r.get("result", {}).get("value")

    def open(self, url, dark):
        self.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "dark" if dark else "light"}]}, True)
        self.call("Page.navigate", {"url": "about:blank"}, True)
        self.wait("Page.loadEventFired")
        self.events = []
        self.call("Page.navigate", {"url": url}, True)
        self.wait("Page.loadEventFired")
        self.settle()

    def settle(self):
        # Timers of the page (a toast, a hint) get their turn.
        self.eval("new Promise(function (r) { setTimeout(r, 150); })")

    def problems(self):
        out = []
        for m in self.events:
            p, what = m.get("params", {}), m.get("method")
            if what == "Runtime.exceptionThrown":
                d = p.get("exceptionDetails", {})
                out.append("exception: %s %s" % (d.get("text", ""), (d.get("exception") or {}).get("description", "")))
            elif what == "Runtime.consoleAPICalled" and p.get("type") in ("error", "assert", "warning"):
                out.append("console.%s: %s" % (p.get("type"), " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))))
            # Errors only from the browser's own log: a newer chromium's
            # deprecation warning is no fault of the page and must not stop
            # the build. Policy refusals are errors.
            elif what == "Log.entryAdded" and p.get("entry", {}).get("level") == "error":
                e = p["entry"]
                out.append("%s %s: %s" % (e.get("source"), e.get("level"), e.get("text")))
        self.events = []
        return out

    def logs(self):
        return [" ".join(str(a.get("value", "")) for a in m["params"].get("args", []))
                for m in self.events if m.get("method") == "Runtime.consoleAPICalled" and m["params"].get("type") == "log"]

    def close(self):
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.p.wait()


# Every button of the page pressed once, from the last one up, the list read
# again after each press: what a press draws (a card, a hint, a new row of
# settings) comes after the button and is not pressed again, what comes
# before it is still there. Buttons that leave the view (the tabs, a
# program's name) are pressed by `go` on their own. Links are not followed.
NAV = "#tab-vulns, #tab-apps, .appgo"
# Each line of an explanation is a sample and its words. A line that lost one
# (a node moved into another card) puts its words in the sample column. Counted
# after every press: the last press (open or close every finding) can hide it.
TORN = "[].slice.call(document.querySelectorAll('.pop .pg')).filter(function (e) { return e.childNodes.length !== 2; }).length"
PRESS_ALL = """(async function () {
  var n = 0, torn = 0, i = document.querySelectorAll('button').length - 1;
  for (; i >= 0 && n < 500; i--) {
    var b = document.querySelectorAll('button')[i];
    if (!b || b.matches(%s)) continue;
    b.click(); n++;
    await new Promise(function (r) { setTimeout(r, 0); });
    torn = Math.max(torn, %s);
  }
  return [n, torn];
})()""" % (json.dumps(NAV), TORN)

# Every explanation, opened with its "?" at the bottom and at the top of the
# window, with every finding open: the ones that do not fit in the window
# whole (an explanation drawn under a "?" at the bottom edge was cut off),
# that cover their "?", and the ones that scroll inside themselves although
# the window had room for them whole beside the "?" (the help on the levels
# did, under a "?" near the top of a short window, and a reader moving the
# mouse there to scroll it lost it on the way).
OFF_SCREEN = """(async function () {
  var tick = function () { return new Promise(function (r) { setTimeout(r, 0); }); };
  for (var k = 0, shut; k < 200 && (shut = document.querySelector('.rowhit[aria-expanded=false]')); k++) { shut.click(); await tick(); }
  var vw = document.documentElement.clientWidth, vh = document.documentElement.clientHeight, bad = [], scrolls = [], seen = 0;
  var qs = [].slice.call(document.querySelectorAll('.q')).filter(function (q) { return q.getClientRects().length; });
  for (var i = 0; i < qs.length; i++) {
    for (var end = 0; end < 2; end++) {
      var q = qs[i], at = q.getBoundingClientRect();
      window.scrollBy(0, end ? at.top - 1 : at.bottom - vh + 1);
      q.click(); await tick(); seen++;
      var pop = q.parentNode.querySelector('.pop'), r = pop.getBoundingClientRect(), a = q.getBoundingClientRect();
      var where = q.getAttribute('aria-label') + (end ? ' (top)' : ' (bottom)');
      if (!(r.height > 0 && r.top >= 0 && r.left >= 0 && r.bottom <= vh && r.right <= vw)) bad.push(where);
      else if (r.left < a.right && a.left < r.right && r.top < a.bottom && a.top < r.bottom) bad.push(where + ' covers its "?"');
      else if (pop.scrollHeight > pop.clientHeight + 1) scrolls.push(where);
      q.click(); await tick();
    }
  }
  return [seen, bad, scrolls];
})()"""

# Where the "?" of the levels and its explanation are, the explanation shown
# by the mouse: [x, y] of the "?", a point in the gap between the two and a
# point inside the explanation, and whether it is shown.
HOVER_AT = """(function () {
  var q = document.querySelector('.q[aria-label="About the levels"]'), pop = q.parentNode.querySelector('.pop');
  var a = q.getBoundingClientRect(), r = pop.getBoundingClientRect();
  var shown = getComputedStyle(pop).display !== 'none';
  var gap = !shown ? null : r.top >= a.bottom ? [a.left + a.width / 2, (a.bottom + r.top) / 2]
    : r.bottom <= a.top ? [a.left + a.width / 2, (r.bottom + a.top) / 2]
    : r.left >= a.right ? [(a.right + r.left) / 2, a.top + a.height / 2] : [(r.right + a.left) / 2, a.top + a.height / 2];
  return [[a.left + a.width / 2, a.top + a.height / 2], gap, shown ? [r.left + r.width / 2, r.top + Math.min(r.height / 2, 40)] : null, shown];
})()"""

failures = []
web = None  # the website's page, made once by main()


def go(b, label, url, button, expect, required=True):
    """Open the page, press the first button matching `button`, and see the
    view it leads to drawn without an error. Whether there was one."""
    b.open(url, False)
    pressed = b.eval("(function () { var e = document.querySelector(%s); if (!e) return false; e.click(); return true; })()" % json.dumps(button))
    b.settle()
    probs = b.problems()
    if not pressed:
        if required:
            probs.append("no button %s" % button)
    elif not b.eval(expect):
        probs.append("the view after %s drew less than expected (%s)" % (button, expect))
    for p in probs:
        failures.append("%s: %s" % (label, p))
    print("%-34s %s" % (label, "errors" if probs else "ok" if pressed else "none there"))
    return pressed


NOTES_SHOWN = """(function () {
  var all = document.querySelector('.msg.all'), m = all && /^(\\d+) values? need/.exec(all.textContent);
  var shown = [].slice.call(document.querySelectorAll('.msg:not(.all)')).filter(function (e) { return e.textContent; }).length;
  return (m ? Number(m[1]) : 0) === shown;
})()"""


def look(b, label, url, dark, expect=None, press=True):
    b.open(url, dark)
    got = b.eval(expect) if expect else True
    pressed, torn = b.eval(PRESS_ALL) if press else (0, 0)
    b.settle()
    probs = b.problems()
    if not got:
        probs.append("the page drew less than expected (%s)" % expect)
    torn = max(torn, b.eval(TORN))
    if torn:
        probs.append("%d lines of the explanations miss their sample or their words" % torn)
    tag = "%s%s" % (label, " dark" if dark else "")
    for p in probs:
        failures.append("%s: %s" % (tag, p))
    print("%-34s %s, %d buttons pressed" % (tag, "errors" if probs else "ok", pressed))


def main():
    full = report("full", True)
    empty = report("empty", False)
    # Failed sources, one of them the settings: the row links to the settings page.
    failing = report("failing", True, FAILED_SOURCE="1")
    # The same state opened with critical findings only (report_levels).
    crit_only = report("crit-only", True, {"report_levels": ["critical"]})
    demo = demo_page()
    global web
    web = web_page()
    pages = [
        ("settings none", settings("s-none", None)),
        ("settings good", settings("s-good", {
            "channels": {"stable": "nixos-26.05", "unstable": "nixos-unstable"}, "lock_file": "~/nixos-config/flake.lock",
            "lock_inputs": {"stable": "nixpkgs", "unstable": "nixpkgs-unstable"},
            "hints": {"update": "nix flake update && nixos-rebuild switch", "kernel": "", "urgent": ""},
            "classifier": {"provider": "gemini", "model": "", "url": "", "key_file": "~/.config/seqnix/classifier.key", "threshold": 0.9},
            "ignore": [{"key": "T:NIXPKGS-2026-0001:foo", "level": "high", "reason": "the program is never started here"}]})),
        ("settings bad", settings("s-bad", {
            "channels": {"Stable": "nixos-26.05", "in": "nixos-unstable"}, "lock_inputs": {"stable": "nixpkgs"},
            "classifier": {"provider": "local", "url": "http://127.0.0.1:99999/x", "key_file": "/nix/store/x-key", "threshold": 0.3, "max_per_run": 50},
            "ignore": {"key": "T:NIXPKGS-2026-0001:foo"}})),
        ("settings web", web),
    ]
    b = Browser()
    try:
        url = "file://" + full
        b.open(url + "#programs", False)
        ids = b.eval("JSON.parse(document.getElementById('data').textContent).findings.map(function (f) { return f.id; })") or []
        apps = b.eval("[].slice.call(document.querySelectorAll('.rowhit[id^=app-] .pkg')).map(function (e) { return e.firstChild.textContent; })") or []
        b.problems()
        if len(ids) < 10 or len(apps) < 3:
            failures.append("report: %d findings and %d programs drawn, the made-up state has more" % (len(ids), len(apps)))
        has_items = "document.querySelectorAll('.item').length > 0"
        for dark in (False, True):
            look(b, "report", url, dark, has_items)
            look(b, "report by program", url + "#programs", dark, has_items)
            look(b, "report empty", "file://" + empty, dark, "document.body.innerText.trim().length > 0")
            look(b, "report failing", "file://" + failing, dark, has_items)
            look(b, "demo report", "file://" + demo, dark, has_items)
            look(b, "demo report by program", "file://" + demo + "#programs", dark, has_items)
            for label, path in pages:
                # Every value the summary counts has its red note on the page: a
                # note of a block that is not drawn left the reader stuck once.
                look(b, label, "file://" + path, dark, "document.querySelectorAll('input,select').length > 0 && " + NOTES_SHOWN)
        # Every explanation inside the window, in a wide one, in half of a small
        # laptop screen (a window snapped to one side) and in a short one.
        for w, ht in ((1280, 1000), (683, 768), (1280, 560)):
            b.call("Emulation.setDeviceMetricsOverride", {"width": w, "height": ht, "deviceScaleFactor": 1, "mobile": False}, True)
            # The cards of programs have no "?", only the page's own two remain there.
            for frag, least in (("", 20), ("#programs", 4)):
                tag = "report%s explanations %dx%d" % (" by program" if frag else "", w, ht)
                b.open(url + frag, False)
                seen, bad, scrolls = b.eval(OFF_SCREEN)
                probs = b.problems()
                if seen < least:
                    probs.append("only %d explanations opened, the made-up state has more" % seen)
                if bad:
                    probs.append("%d explanations do not fit in the window: %s" % (len(bad), ", ".join(bad[:5])))
                if scrolls:
                    probs.append("%d explanations scroll though the window has room beside their \"?\": %s" % (len(scrolls), ", ".join(scrolls[:5])))
                for p in probs:
                    failures.append("%s: %s" % (tag, p))
                print("%-34s %s, %d opened" % (tag, "errors" if probs else "ok", seen))
        # A real mouse: on the "?", across the gap and into its explanation, which
        # must still be there (it vanished in the gap once, so its long text
        # could not be scrolled), and away, after which it must go. In a short
        # window, where the help on the levels goes beside its "?".
        b.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 560, "deviceScaleFactor": 1, "mobile": False}, True)
        b.open(url, False)
        mouse = lambda xy: b.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": xy[0], "y": xy[1]}, True)
        probs = b.problems()
        q, _, _, _ = b.eval(HOVER_AT)
        mouse(q)
        b.eval("new Promise(function (r) { setTimeout(r, 50); })")
        _, gap, inside, shown = b.eval(HOVER_AT)
        if not shown:
            probs.append("the explanation of the levels is not shown with the mouse on its \"?\"")
        else:
            mouse(gap)
            b.eval("new Promise(function (r) { setTimeout(r, 150); })")
            mouse(inside)
            b.eval("new Promise(function (r) { setTimeout(r, 600); })")
            if not b.eval(HOVER_AT)[3]:
                probs.append("the explanation of the levels went away while the mouse crossed over to it")
            mouse((2, 2))
            b.eval("new Promise(function (r) { setTimeout(r, 600); })")
            if b.eval(HOVER_AT)[3]:
                probs.append("the explanation of the levels stays after the mouse left it")
        probs += b.problems()
        failures.extend("report hover: %s" % p for p in probs)
        print("%-34s %s" % ("report explanation by mouse", "errors" if probs else "ok"))
        b.call("Emulation.clearDeviceMetricsOverride", {}, True)
        # The link of the settings row leads to a page the report wrote next to itself.
        b.open("file://" + failing, False)
        links = b.eval("[].slice.call(document.querySelectorAll('.sources a')).map(function (a) { return a.getAttribute('href'); })") or []
        probs = b.problems()
        if links != ["settings.html"]:
            probs.append("links in the failed sources: %s, expected the settings page once" % links)
        if not os.path.exists(os.path.join(os.path.dirname(failing), "settings.html")):
            probs.append("no settings page next to the report")
        failures.extend("report failing: %s" % p for p in probs)
        print("%-34s %s" % ("report settings link", "errors" if probs else "ok"))
        # A family's release rows: each program's fresh version is drawn, the
        # newer ones too (a new major version was once compared with the
        # other programs' versions, found close to none and dropped).
        b.open(url, False)
        b.eval("document.getElementById('expand').click()")
        b.settle()
        fam = b.eval("""(function () {
          var want = 0, families = 0, advisories = 0, misnamed = 0;
          JSON.parse(document.getElementById('data').textContent).findings.forEach(function (f) {
            f.latest.forEach(function (c) { c.rows.forEach(function (r) { if (r[2] === 'newer') want++; }); });
            if (f.family) families++;
            // A KEV entry matched to one package is "check by hand" too, but
            // never "a program family" (openssh once read that way).
            if (/program family|could not be checked/.test(f.type)) advisories++;
            if (!f.family && /program family/.test(f.type)) misnamed++;
          });
          // A family's programs are labelled as programs, never as installed
          // versions (they are not versions of the engine), and a KEV entry
          // matched to one package by name is no family.
          var labels = [].slice.call(document.querySelectorAll('.card dt')).map(function (dt) { return dt.textContent; });
          var drawn = labels.filter(function (t) { return /^Programs that contain/.test(t); }).length;
          var wrong = families && families < advisories && drawn === families && !misnamed ? 0 : 1;
          // A family's row names the engine and its card the programs, also
          // with one program here (ferdium once stood alone as the package
          // of a Chromium entry, its card a bare version).
          var single = 0;
          JSON.parse(document.getElementById('data').textContent).findings.forEach(function (f) {
            if (!f.family) return;
            var item = document.getElementById(f.id), pkg = item && item.querySelector('.irow .pkg');
            var n = {}; f.versions.forEach(function (v) { n[v.name] = true; });
            var progs = Object.keys(n);
            if (progs.length === 1) single++;
            if (!f.family_name || !pkg || pkg.textContent.indexOf(f.family_name) !== 0) wrong = 1;
            if (progs.length === 1 && pkg && pkg.textContent.indexOf('in ' + progs[0]) < 0) wrong = 1;
            if (!item || !item.querySelector('.insts.multi .iname')) wrong = 1;
          });
          if (!single) wrong = 1;
          return [want, document.querySelectorAll('.fixes .ver.newer').length, wrong, families, advisories, drawn];
        })()""")
        probs = b.problems()
        if not fam or fam[2]:
            probs.append("family cards: %s in the data of %s program-family findings, %s labelled as programs" % tuple(fam[3:] if fam else ("?", "?", "?")))
        if not fam or fam[0] < 2 or fam[0] != fam[1]:
            probs.append("family rows newer than installed: %s in the data, %s drawn" % tuple(fam[:2] if fam else ("?", "?")))
        for p in probs:
            failures.append("report family rows: %s" % p)
        print("%-34s %s" % ("report family rows", "errors" if probs else "ok, %d newer" % fam[0]))
        # Each finding and each program opened from the address, as a link from
        # a notification or a reload does.
        # Every button of each card is pressed there.
        chips = 0
        for i in ids:
            look(b, "report #" + i, url + "#" + i, False, "!!document.querySelector('.card')")
            chips += bool(go(b, "report #%s, a program's name" % i, url + "#" + i, ".card .appgo",
                             "location.hash.indexOf('#programs/') === 0 && !!document.querySelector('.acard')", False))
        if chips < 3:
            failures.append("report: only %d cards have a program's name to press, the made-up state has more" % chips)
        go(b, "report, tab by program", url, "#tab-apps", "document.querySelectorAll('.item').length > 0 && location.hash === '#programs'")
        go(b, "report, tab by vulnerability", url + "#programs", "#tab-vulns", "document.querySelectorAll('.item').length > 0 && location.hash === ''")
        for name in apps:
            frag = "#programs/" + urllib.parse.quote(name, safe="")
            look(b, "report " + frag, url + frag, False, "!!document.querySelector('.acard')")
        # Opened with critical only: the levels as the settings say, and a
        # program's address (a reload of the view by program) still opens
        # every program, whatever its level.
        crit_url = "file://" + crit_only
        look(b, "report critical only", crit_url, False,
             "['critical', 'high', 'watch', 'info'].map(function (l) { return document.getElementById('lvl-' + l).getAttribute('aria-pressed'); }).join() === 'true,false,false,false'",
             press=False)
        for name in apps:
            frag = "#programs/" + urllib.parse.quote(name, safe="")
            look(b, "report critical only " + frag, crit_url + frag, False, "!!document.querySelector('.acard')", press=False)
        b.open("file://" + demo, False)
        shows = b.eval(DEMO_SHOWS)
        if shows:
            failures.append("demo report: " + "; ".join(shows))
        print("%-34s %s" % ("demo shows", "errors" if shows else "the real cases, no stale warning, no dead links"))
        lock_parity(b)
        page_snippets(b)
        try_command(b)
        readme_snippets()
        # The settings page's self-test: every sample through the page's checks.
        path = pages[0][1]
        b.open("file://" + path + "#selftest", True)
        want = b.eval("JSON.parse(document.getElementById('data').textContent).samples.length")
        said = " ".join(b.logs())
        probs = b.problems()
        m = re.search(r"settings selftest: (\d+) samples ok", said)
        if probs or not m or int(m.group(1)) != want or want < 30:
            failures.append("settings self-test: %s, %s of %s samples" % ("; ".join(probs) or "no error", m.group(1) if m else "none", want))
        print("%-34s %s" % ("settings self-test", "ok, %s samples" % want if m else "failed"))
    finally:
        b.close()
    if failures:
        print("\n".join(["", "page_check: the pages are broken:"] + failures + ["", "page_check: what it saw is kept in " + WORK]), file=sys.stderr)
        sys.exit(1)
    shutil.rmtree(WORK, ignore_errors=True)
    print("page_check: all pages ok")


main()
