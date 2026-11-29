#!/usr/bin/env python3
"""Put the style and script of a page as they are on disk into a page that
was already built, with the Content-Security-Policy hashes computed again.
For looking at a change of the CSS or JS without building the tool: `just
report-shot fast`, `just settings-shot fast`. Never used for a page anyone
relies on. The script block is made the way report.rs `page_script` makes
it: base.js and the page's own script in one function in strict mode.

Run: python3 -I tests/report_splice.py <page.html> <page script> <style>...
     (report: report.js report.css, settings: settings.js report.css settings.css)
"""

import base64
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "crates", "seqnix", "src")
path, page_js, styles = sys.argv[1], sys.argv[2], sys.argv[3:]


def read(name):
    with open(os.path.join(SRC, name), encoding="utf-8") as f:
        return f.read()


css = [read(n) for n in styles]
js = "(function () {\n'use strict';\n" + read("base.js") + read(page_js) + "})();\n"
with open(path, encoding="utf-8") as f:
    html = f.read()


def sri(text):
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


# The last style block is the logo's (report.rs mark_css): made by the tool,
# kept as it was built.
old_styles = re.findall(r"<style>.*?</style>\n", html, flags=re.S)
if len(old_styles) != len(css) + 1:
    sys.exit(f"report_splice: {path} has {len(old_styles)} style blocks, {len(css)} given and one for the logo expected")
css.append(old_styles[-1][len("<style>"):-len("</style>\n")])
start = html.index(old_styles[0])
end = html.index(old_styles[-1]) + len(old_styles[-1])
html = html[:start] + "".join(f"<style>{c}</style>\n" for c in css) + html[end:]
html, n2 = re.subn(r"<script>.*?</script>\n</body>", lambda m: f"<script>{js}</script>\n</body>", html, count=1, flags=re.S)
hashes = " ".join(f"'{sri(c)}'" for c in css)
html, n3 = re.subn(r"style-src [^;]*; script-src '[^']*'", lambda m: f"style-src {hashes}; script-src '{sri(js)}'", html, count=1)
if (n2, n3) != (1, 1):
    sys.exit(f"report_splice: {path} does not look like a seqnix page ({n2}, {n3})")
with open(path, "w", encoding="utf-8") as f:
    f.write(html)
