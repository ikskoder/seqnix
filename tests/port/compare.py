# Compares the answers of a reference (expect: Python's json, re or
# datetime, or vulnix) with the Rust code's (got), line by line. "ERRJSON <start>" in expect matches "ERR <start>: "
# followed by the Rust reader's own description of a JSON error, and
# "ERRFORMAT" (Python raised a TypeError or AttributeError) matches "ERR the
# format changed (...)".
#
#   python3 -I tests/port/compare.py <cases> <expect> <got> <differences out>
import sys

JSON_WORDS = ("not valid JSON", "cut short", "nested too deep", "a number too large", "text that is not UTF-8")
cases, expect, got, out = sys.argv[1:5]
n_cases, n_rows, bad = 0, 0, []
with open(cases) as c:
    n_cases = sum(1 for _ in c)
c, e, g = open(cases), open(expect), open(got)
for case, want, have in zip(c, e, g):  # streamed: cases can be large
    case, want, have = case.rstrip("\n")[:300], want.rstrip("\n"), have.rstrip("\n")
    n_rows += 1
    if want == "ERRFORMAT":
        if have.startswith("ERR the format changed ("):
            continue
    elif want.startswith("ERRJSON "):
        start = "ERR " + want[len("ERRJSON "):] + ": "
        if have.startswith(start) and have[len(start):].startswith(JSON_WORDS):
            continue
    elif want == have:
        continue
    bad.append(f"{case}\t{want}\t{have}")
if n_rows != n_cases:
    bad.append(f"answers for {n_rows} of {n_cases} cases")
with open(out, "w") as f:
    f.write("".join(b + "\n" for b in bad))
print(f"{n_cases} cases, {len(bad)} differences (listed in {out})")
sys.exit(1 if bad else 0)
