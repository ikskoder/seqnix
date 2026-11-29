# Check of the phrase search of crates/seqnix/src/wording.rs against
# Python's own `re` with re.IGNORECASE, the behaviour wording.rs copies:
# the two patterns (copied below from the first version of the tool, where
# they were measured, see the comments of wording.rs), the characters that
# Python's case-insensitive matching takes for an ASCII letter, every title
# and description of a real tracker copy, and texts made of the phrases and
# their near misses with case changes, those characters and odd spaces. The
# answer per text: [narrow hit, wide hit, the stored digest].
#
#   python3 -I tests/port/phrase_gen.py <out dir> <issues.json...>
import hashlib, json, os, random, re, sys

OUT, COPIES = sys.argv[1], sys.argv[2:]
random.seed(20261113)
MAL_RE = re.compile(
    r"backdoor|embedded malicious code|malicious code (was|has been|were) (added|inserted|introduced|injected|included)"
    r"|(inserted|injected|introduced|contains?|containing) malicious code"
    r"|supply[- ]chain (attack|compromise)|compromised (release|tarball|maintainer account|package|version)"
    r"|trojani[sz]ed",
    re.I,
)
WIDE_RE = re.compile(r"backdoor|malicious|malware|trojan|compromised|supply[- ]chain|tamper(ed|ing)|CWE-50[67]|CWE-51[0-2]", re.I)

# wording.rs folds text by a fixed list of the non-ASCII characters that
# Python's case-insensitive matching takes for an ASCII letter. Check it.
folds = {}
any_letter = re.compile("[a-z]", re.I)
for cp in range(0x80, 0x110000):
    if any_letter.fullmatch(chr(cp)):
        folds[cp] = [l for l in "abcdefghijklmnopqrstuvwxyz" if re.fullmatch(l, chr(cp), re.I)]
assert folds == {0x130: ["i"], 0x131: ["i"], 0x17F: ["s"], 0x212A: ["k"]}, folds

MAL_BITS = ["backdoor", "embedded malicious code", "malicious code was added", "malicious code has been injected",
            "malicious code were included", "inserted malicious code", "contains malicious code",
            "contain malicious code", "containing malicious code", "supply-chain attack", "supply chain compromise",
            "compromised release", "compromised maintainer account", "compromised version", "trojanised", "trojanized"]
NEAR = ["back door", "malicious server", "contain  malicious code", "malicious code is", "supply-chainattack",
        "supply_chain attack", "compromised host", "trojan", "malware", "tampered", "tampering", "tamper",
        "CWE-506", "cwe-507", "CWE-509", "CWE-510", "CWE-512", "CWE-513", "compromised", "supply chain",
        "Supply-Chain", "malicious", "a malicious server could execute malicious code"]
FOLD = {"s": "\u017f", "k": "\u212a"}


def mangle(t):
    out = []
    for ch in t:
        r = random.random()
        if r < 0.15:
            ch = ch.upper()
        elif r < 0.2 and (ch in FOLD or ch == "i"):
            ch = FOLD[ch] if ch != "i" else random.choice(["\u0131", "\u0130"])
        elif r < 0.21 and ch == " ":
            ch = random.choice(["\t", "  ", "\n", "\u00a0"])
        out.append(ch)
    return "".join(out)


def made():
    parts = []
    for _ in range(random.randrange(0, 5)):
        r = random.random()
        if r < 0.3:
            parts.append(random.choice(MAL_BITS))
        elif r < 0.6:
            parts.append(random.choice(NEAR))
        else:
            parts.append(random.choice(["the", "a remote attacker", "\u00e9t\u00e9", "\u03bd\u03b1\u03b9", "x", "", "1.2.3"]))
    t = random.choice([" ", "", "-"]).join(parts)
    return mangle(t) if random.random() < 0.6 else t


texts = []
for path in COPIES:
    with open(path, encoding="utf-8") as f:
        for it in json.load(f).get("issues", {}).values():
            for sg in it.get("sug") or []:
                for k in ("title", "desc"):
                    if isinstance(sg.get(k), str):
                        texts.append(sg[k])
                texts.append(f"{sg.get('title') or ''} {sg.get('desc') or ''}")  # wording_text
texts += [made() for _ in range(40000)]
os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "cases.txt"), "w") as c, open(os.path.join(OUT, "expect.txt"), "w") as e:
    for t in texts:
        c.write(json.dumps(t) + "\n")
        digest = hashlib.sha256(t.encode("utf-8")).hexdigest()[:24]
        e.write(json.dumps([bool(MAL_RE.search(t)), bool(WIDE_RE.search(t)), digest]) + "\n")
print(len(texts), "texts")
