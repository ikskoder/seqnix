#!/usr/bin/env python3
"""A screenshot of a page scrolled down by some pixels, through the DevTools
pipe of headless chromium: its --screenshot paints nothing once the page
scrolls, and what stays put while scrolling (the row of an open finding)
can only be seen scrolled. Offline like the other shots. Used by `just
report-shot`.

Run: python3 -I tests/report_scrolled.py <file url> <out.png> <width> <height> <scroll y> [--dark] [--click <element id>]

--click presses that button first (a row of the view by program, say), as a reader would.
"""
import base64, json, os, shlex, shutil, subprocess, sys, tempfile, time
url, out, w, hgt, y = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
rest = sys.argv[6:]
dark = '--dark' in rest
click = rest[rest.index('--click') + 1] if '--click' in rest else None
cr, pw = os.pipe()   # chrome reads fd 3 <- we write pw
pr, cw = os.pipe()   # chrome writes fd 4 -> we read pr
prof = tempfile.mkdtemp(dir=os.environ.get("TMPDIR", "."))
args = ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
        "--host-resolver-rules=MAP * ~NOTFOUND", "--hide-scrollbars", "--force-device-scale-factor=1",
        "--user-data-dir=" + prof, "--remote-debugging-pipe", "--window-size=%d,%d" % (w, hgt)]
if dark:
    args.append("--force-dark-mode")
cmd = "exec %s about:blank 3<&%d 4>&%d" % (" ".join(shlex.quote(a) for a in args), cr, cw)
p = subprocess.Popen(["sh", "-c", cmd], pass_fds=(cr, cw), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
os.close(cr); os.close(cw)
buf = b""; n = 0
def call(method, params=None, session=None):
    global buf, n
    n += 1
    msg = {"id": n, "method": method, "params": params or {}}
    if session: msg["sessionId"] = session
    os.write(pw, json.dumps(msg).encode() + b"\0")
    while True:
        while b"\0" not in buf:
            chunk = os.read(pr, 1 << 20)
            if not chunk: raise SystemExit("chrome closed the pipe")
            buf += chunk
        raw, buf = buf.split(b"\0", 1)
        m = json.loads(raw)
        if m.get("id") == n:
            if "error" in m: raise SystemExit(str(m["error"]))
            return m["result"]
try:
    t = call("Target.createTarget", {"url": "about:blank"})["targetId"]
    s = call("Target.attachToTarget", {"targetId": t, "flatten": True})["sessionId"]
    call("Page.enable", None, s)
    call("Emulation.setDeviceMetricsOverride", {"width": w, "height": hgt, "deviceScaleFactor": 1, "mobile": False}, s)
    call("Page.navigate", {"url": url}, s)
    time.sleep(1.5)
    if click:
        r = call("Runtime.evaluate", {"expression": "(function () { var e = document.getElementById(%s); if (!e) return false; e.click(); return true; })()" % json.dumps(click), "returnByValue": True}, s)
        if not r.get("result", {}).get("value"):
            raise SystemExit("no element " + click)
        time.sleep(0.3)
    call("Runtime.evaluate", {"expression": "window.scrollBy(0, %d)" % y}, s)
    time.sleep(0.5)
    data = call("Page.captureScreenshot", {"format": "png"}, s)["data"]
    open(out, "wb").write(base64.b64decode(data))
    print("ok", out)
finally:
    p.kill()
    p.wait()
    shutil.rmtree(prof, ignore_errors=True)
