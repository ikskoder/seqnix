# What the Rust JSON reader (crates/nvdscan/src/json.rs) answers, in terms of
# Python's json: Python's answer with the deliberate differences of json.rs
# applied, and nothing else (the limit of values is never reached by the
# documents of jdiff_gen.py).
import json, sys

MAX_DEPTH = 128  # json.rs MAX_DEPTH


def _no_constant(name):
    raise ValueError("constant")


def _depth_and_finite(v):
    """Deepest nesting of containers, and whether every float is finite."""
    deepest, finite, stack = 0, True, [(v, 0)]
    while stack:
        x, d = stack.pop()
        if isinstance(x, (list, dict)):
            d += 1
            deepest = max(deepest, d)
            stack.extend((y, d) for y in (x.values() if isinstance(x, dict) else x))
        elif isinstance(x, float) and (x != x or abs(x) == float("inf")):
            finite = False
    return deepest, finite


def _lone(s):
    """A lone surrogate becomes U+FFFD."""
    return "".join(chr(0xFFFD) if 0xD800 <= ord(c) <= 0xDFFF else c for c in s)


def _fix(x):
    if isinstance(x, str):
        return _lone(x)
    if isinstance(x, list):
        return [_fix(y) for y in x]
    if isinstance(x, dict):
        out = {}
        for k, y in x.items():  # keys that now collide: the last value at the first place
            out[_lone(k)] = _fix(y)
        return out
    return x


def read(doc, lossy=False):
    """(True, value) as json.rs reads `doc` (bytes), or (False, None). With
    `lossy`, as `parse_lossy` reads it: bytes that are not UTF-8 replaced."""
    try:
        text = doc.decode("utf-8", errors="replace" if lossy else "strict")
        v = json.loads(text)
        json.loads(text, parse_constant=_no_constant)  # NaN, Infinity, -Infinity: refused
    except (ValueError, RecursionError):
        return False, None
    deepest, finite = _depth_and_finite(v)
    if not finite or deepest > MAX_DEPTH:
        return False, None  # a number too large for a float, nesting too deep
    return True, _fix(v)
