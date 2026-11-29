# Check of local time: the offset from UTC that Python's
# datetime.astimezone() gets from glibc, against crates/seqnix/src/tz.rs
# (crates/seqnix/examples/tzdiff.rs) on the same instants. Every zone file of
# the system's zoneinfo by name, some by path or with a leading colon, TZ
# unset and empty, and POSIX rule texts of every form. The instants: a
# monthly walk from 1800 to 2100, each change found by it to the second (one
# second before, at, after), and random ones from year 1000 to 9000. Made-up
# zone files too: version 1 only, a slim version 2 file, no transitions with
# a footer, only daylight-time types, the first type in daylight time, an
# empty footer, version 3.
#
# Kept out (deliberate differences, tz.rs): rule texts that are not well
# formed, rules with daylight time but no dates (glibc reads posixrules), offsets
# of 24 hours or more (Python refuses them).
#
#   python3 -I tests/port/tz_gen.py <out dir>
import json, os, random, sys, time
from datetime import datetime, timezone

OUT = os.path.abspath(sys.argv[1])
os.makedirs(OUT, exist_ok=True)
random.seed(20261114)
ZI = "/usr/share/zoneinfo"
os.environ.pop("TZDIR", None)


def offset(ts):
    return int(datetime.fromtimestamp(ts, timezone.utc).astimezone().utcoffset().total_seconds())


def instants():
    out = set()
    year = 365 * 86400
    start, end = -170 * year, 130 * year
    prev_t, prev = start, offset(start)
    t = start
    while t < end:
        t += 30 * 86400
        o = offset(t)
        if o != prev:
            lo, hi = prev_t, t  # offset(lo) == prev, offset(hi) != prev
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if offset(mid) == prev:
                    lo = mid
                else:
                    hi = mid
            out.update((hi - 1, hi, hi + 1))
        prev_t, prev = t, o
    out.update(random.randrange(-970 * year, 7000 * year) for _ in range(60))
    out.update(random.randrange(start, end) for _ in range(60))
    return sorted(out)


def zone_files():
    names = []
    for d, dirs, files in os.walk(ZI):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(d, f)
            with open(p, "rb") as fh:
                if fh.read(4) == b"TZif":
                    names.append(os.path.relpath(p, ZI))
    return names


def name():
    return random.choice(["EST", "CET", "ABC", "<+03>", "<-0330>", "<UTC+1>", "XYZ"])


def date():
    r = random.random()
    if r < 0.6:
        return f"M{random.randrange(1, 13)}.{random.randrange(1, 6)}.{random.randrange(0, 7)}"
    if r < 0.8:
        return f"J{random.randrange(1, 366)}"
    return str(random.randrange(0, 366))


def clock(cap):
    h = random.randrange(0, cap)
    r = random.random()
    if r < 0.4:
        return str(h)
    if r < 0.8:
        return f"{h}:{random.randrange(0, 60):02d}"
    return f"{h}:{random.randrange(0, 60)}:{random.randrange(0, 60)}"


def rule():
    std = name() + random.choice(["", "-", "+"]) + clock(23)
    if random.random() < 0.2:
        return std
    dst = name() + (random.choice(["", "-", "+"]) + clock(23) if random.random() < 0.5 else "")
    t = lambda: ("/" + random.choice(["", "-"]) + clock(168)) if random.random() < 0.5 else ""
    return f"{std}{dst},{date()}{t()},{date()}{t()}"


def tzif(version, trans, types, footer, v1=True):
    """A TZif file: transitions [(time, type)], types [(offset, dst)], footer text or None."""
    import struct
    chars = b"LMT\0STD\0DST\0"

    def block(wide, tr):
        out = struct.pack(">4sc15x6l", b"TZif", version, 0, 0, 0, len(tr), len(types), len(chars))
        fmt = ">q" if wide else ">l"
        out += b"".join(struct.pack(fmt, t) for t, _ in tr) + bytes(i for _, i in tr)
        out += b"".join(struct.pack(">lBB", o, d, 4 if d else 0) for o, d in types) + chars
        return out

    data = block(False, [x for x in trans if -2**31 <= x[0] < 2**31] if v1 else [])
    if version != b"\0":
        data += block(True, trans) + b"\n" + (footer or "").encode() + b"\n"
    return data


def synthetic_zones():
    d = os.path.join(OUT, "zones")
    os.makedirs(d, exist_ok=True)
    year = 365 * 86400
    out = []
    for n in range(60):
        k = n % 6
        types = [(random.choice([-3600 * 5, 3600, 19800, -12600, 0, 3600 * 13]), False),
                 (random.choice([-3600 * 4, 7200, 23400, 3600 * 14]), True)]
        if k == 3:
            types = [(t[0], True) for t in types]  # every type daylight time
        if k == 4:
            types = types[::-1]  # the first type is daylight time
        trans = sorted((random.randrange(-80 * year, 70 * year), random.randrange(len(types)))
                       for _ in range(random.randrange(1, 30)))
        footer = random.choice(["CET-1CEST,M3.5.0,M10.5.0/3", "<+0545>-5:45", "EST5EDT,M3.2.0,M11.1.0", ""])
        version = b"2"
        if k == 0:
            version, footer = b"\0", None  # version 1, no footer
        if k == 2:
            trans = []  # no transitions: glibc ignores the footer
        if k == 5:
            version = b"3"
        p = os.path.join(d, f"zone{n}")
        with open(p, "wb") as f:
            f.write(tzif(version, trans, types, footer, v1=k != 1))
        out.append(p)
    return out


files = zone_files()
tzs = [None, "", ":", "UTC", ":UTC", "Nowhere/Zone"]
tzs += files
tzs += [":" + f for f in random.sample(files, 40)] + [ZI + "/" + f for f in random.sample(files, 40)]
tzs += ["CET-1CEST,M3.5.0,M10.5.0/3", "EST5EDT,M3.2.0,M11.1.0", "<+0330>-3:30", "AEST-10AEDT,M10.1.0,M4.1.0/3",
        "NZST-12NZDT,M9.5.0,M4.1.0/3", "IST-2IDT,M3.4.4/26,M10.5.0", "<-03>3<-02>,M3.5.0/-2,M10.5.0/-1",
        "XXX-1YYY,J1/0,J365/25", "XXX3YYY,0/0,365/24", "AAA0BBB,J60,J300", "AAA0BBB,59,300"]
tzs += [rule() for _ in range(400)]
tzs += synthetic_zones()
with open(os.path.join(OUT, "cases.txt"), "w") as c, open(os.path.join(OUT, "expect.txt"), "w") as e:
    for tz in tzs:
        if tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = tz
        time.tzset()
        ts = instants()
        c.write(json.dumps({"tz": tz, "ts": ts}) + "\n")
        e.write(json.dumps([offset(t) for t in ts]) + "\n")
