# Check of the JSON module: writes documents and the answers the Rust
# reader must give, which are Python's json answers with the
# deliberate differences of crates/nvdscan/src/json.rs applied, and nothing
# else. Any line where the two differ is a defect of one of them.
#
#   python3 -I tests/port/jdiff_gen.py <out dir> <JSONTestSuite test_parsing dir> <feed.json...>
#
# Writes cases.txt (one document per line, in hex), expect.txt and names.txt
# (where each case came from). Deterministic: the same inputs give the same
# cases.
import json, os, random, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rust_json import MAX_DEPTH, read

OUT, SUITE, FEEDS = sys.argv[1], sys.argv[2], sys.argv[3:]
random.seed(20261113)


def expect(doc, lossy=False):
    ok, v = read(doc, lossy)
    if not ok:
        return "ERR"
    return "OK " + json.dumps(v, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


cases = []  # (name, bytes)

for name in sorted(os.listdir(SUITE)):
    with open(os.path.join(SUITE, name), "rb") as f:
        cases.append(("suite/" + name, f.read()))

subtrees = []
for path in FEEDS:
    with open(path, "rb") as f:
        raw = f.read()
    cases.append(("feed/" + os.path.basename(path), raw))
    try:
        v = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        continue
    found, stack = [], [v]
    while stack and len(found) < 200000:
        x = stack.pop()
        found.append(x)
        if isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    for x in random.sample(found, min(len(found), 3000)):
        s = json.dumps(x, ensure_ascii=random.random() < 0.5, indent=random.choice([None, None, 1, "\t"]))
        if len(s) <= 6000:
            subtrees.append(s.encode("utf-8"))
for i, s in enumerate(subtrees):
    cases.append((f"subtree/{i}", s))

# Numbers: around the integer limits, random lexemes, and the exact text of
# random doubles (every bit pattern class, denormals included).
ints = ["9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809",
        "0", "-0", "1" + "0" * 400, "-" + "9" * 5000]
for n in ints:
    cases.append(("number/int", n.encode()))
for _ in range(20000):
    bits = random.getrandbits(64)
    x = struct.unpack("<d", struct.pack("<Q", bits))[0]
    if x == x and abs(x) != float("inf"):
        cases.append(("number/double", repr(x).encode()))
for _ in range(10000):
    lex = random.choice(["", "-"]) + random.choice(["0", str(random.randrange(1, 10**random.randrange(1, 25)))])
    if random.random() < 0.6:
        lex += "." + str(random.randrange(10**random.randrange(1, 20))).zfill(random.randrange(1, 4))
    if random.random() < 0.6:
        lex += random.choice("eE") + random.choice(["", "+", "-"]) + str(random.randrange(0, 420))
    cases.append(("number/lexeme", lex.encode()))

# Strings: escapes of every kind, surrogates alone and in pairs, raw UTF-8.
PIECES = ["a", " ", "~", "\x7f", "é", "中", "😀", "\\n", "\\t", "\\b", "\\f", "\\/", "\\\\", '\\"', "\\u0000",
          "\\u001f", "\\u00e9", "\\uFFFF", "\\ud83d\\ude00", "\\ud800", "\\udc00", "\\uDBFF\\uDFFF", "\\ud800\\u0041",
          "\\ud800\\ud800\\udc00", "\\u12", "\\x", "\x01", "\\", '"']
for _ in range(10000):
    body = "".join(random.choice(PIECES) for _ in range(random.randrange(0, 12)))
    s = '"' + body + '"'
    if random.random() < 0.3:
        s = '{"' + body + '":1,"' + random.choice(PIECES) + '":2}'
    cases.append(("string", s.encode("utf-8")))

# Random damage to valid documents: a byte changed, inserted, removed, a span
# repeated, or the end cut off.
SEEDS = [b for n, b in cases if n.startswith(("suite/y_", "suite/i_"))] + subtrees
NOISE = b'"\\{}[],:-+.eE0123456789 \t\n\r/utnfal\x00\x1f\x7f\xc3\xa9\xed\xa0\x80\xf0\x9f\x98\x80\xff'
for i in range(40000):
    b = bytearray(random.choice(SEEDS))
    for _ in range(random.randrange(1, 4)):
        op = random.randrange(5)
        at = random.randrange(len(b) + 1)
        if op == 0 and b and at < len(b):
            b[at] = random.choice(NOISE)
        elif op == 1:
            b[at:at] = bytes([random.choice(NOISE)])
        elif op == 2 and b and at < len(b):
            del b[at]
        elif op == 3 and b:
            end = min(len(b), at + random.randrange(1, 8))
            b[at:at] = b[at:end]
        elif op == 4:
            del b[at:]
    cases.append((f"mutation/{i}", bytes(b)))

# Nesting around the limit.
for d in (MAX_DEPTH - 1, MAX_DEPTH, MAX_DEPTH + 1, 500, 5000):
    cases.append((f"depth/{d}", b"[" * d + b"]" * d))
    cases.append((f"depth/obj{d}", b'{"a":' * d + b"1" + b"}" * d))

os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "cases.txt"), "w") as c, open(os.path.join(OUT, "expect.txt"), "w") as e, \
        open(os.path.join(OUT, "expect-lossy.txt"), "w") as el, open(os.path.join(OUT, "names.txt"), "w") as n:
    for name, doc in cases:
        c.write((doc.hex() or "_") + "\n")
        e.write(expect(doc) + "\n")
        el.write(expect(doc, lossy=True) + "\n")
        n.write(name + "\n")
print(f"{len(cases)} cases", file=sys.stderr)
