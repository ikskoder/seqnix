//! Local time for display, as glibc gives it to Python's
//! `datetime.astimezone()`: the offset from UTC at an instant, from the zone
//! named by `TZ` or `/etc/localtime`.
//!
//! `TZ` unset is `/etc/localtime`, empty is UTC, a leading `:` is dropped.
//! An absolute path is that file, a name is looked up under `TZDIR`. A file
//! is read as TZif: the 64-bit data of version 2 and later (version 1 data
//! otherwise), the transitions, and the footer rule for instants after the
//! last transition. Before the first transition (and in a file without
//! transitions, whatever its footer says) the first standard-time type
//! holds, as in glibc's `__tzfile_compute`. A `TZ` that names no readable
//! file is read as a POSIX rule (`CET-1CEST,M3.5.0,M10.5.0/3`), and the rule
//! of a footer is computed as glibc's `compute_change` does, including its
//! treatment of years up to 1970 as 1970.
//!
//! Deliberate differences: a name is looked up under `TZDIR`, then
//! `/usr/share/zoneinfo`, then `/etc/zoneinfo` (glibc tries `TZDIR` and one
//! directory compiled into it), a rule with daylight time but no dates
//! takes the US dates without looking for a `posixrules` file, and a `TZ`
//! that is neither a readable file nor a well-formed rule is UTC (glibc
//! keeps what it could read of it). An offset of 24 hours or more is used as
//! it is. A footer that is not a well-formed
//! rule is no footer (the last type holds after the last transition), and
//! a footer must end with a newline: glibc reads a broken footer as far as
//! it can, which no zone file of tzdata needs. A `TZ` that is not UTF-8 counts as
//! unset, and a zone file over 1 MB is not read (the next place is tried): no
//! real one is near. Leap seconds are not applied: the offset glibc gives
//! does not include them.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const DAY: i64 = 86_400;
/// No zone file is larger than this.
const MAX_FILE: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Date {
    /// `Jn`: day 1 to 365, February 29 never counted.
    Julian1(i64),
    /// `n`: day 0 to 365, February 29 counted.
    Julian0(i64),
    /// `Mm.w.d`: day `d` (0 Sunday) of week `w` (5 the last) of month `m`.
    Month(i64, i64, i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Change {
    date: Date,
    /// Seconds after local midnight.
    secs: i64,
}

/// A POSIX rule: standard time, and daylight time between two changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    /// Seconds east of UTC.
    std: i64,
    dst: Option<(i64, Change, Change)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    /// (instant, index into `types`), in time order.
    transitions: Vec<(i64, usize)>,
    /// (seconds east of UTC, daylight time).
    types: Vec<(i64, bool)>,
    footer: Option<Rule>,
}

impl Zone {
    fn utc() -> Zone {
        Zone {
            transitions: Vec::new(),
            types: vec![(0, false)],
            footer: None,
        }
    }

    fn fixed_rule(rule: Rule) -> Zone {
        Zone {
            transitions: Vec::new(),
            types: Vec::new(),
            footer: Some(rule),
        }
    }

    /// Seconds east of UTC at `t` (seconds since 1970).
    pub fn offset(&self, t: i64) -> i64 {
        if self.types.is_empty() {
            return self.footer.map_or(0, |r| rule_offset(&r, t));
        }
        let first_std = || {
            self.types
                .iter()
                .find(|ty| !ty.1)
                .or(self.types.first())
                .map_or(0, |ty| ty.0)
        };
        let Some(first) = self.transitions.first() else {
            return first_std();
        };
        if t < first.0 {
            return first_std();
        }
        let last = self.transitions.last().unwrap_or(first);
        if t >= last.0 {
            if let Some(r) = &self.footer {
                return rule_offset(r, t);
            }
            return self.types.get(last.1).map_or(0, |ty| ty.0);
        }
        // The last transition at or before t.
        let i = self.transitions.partition_point(|tr| tr.0 <= t);
        self.transitions
            .get(i.saturating_sub(1))
            .and_then(|tr| self.types.get(tr.1))
            .map_or(0, |ty| ty.0)
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Days before month `m` (1 to 13) in year `y`: glibc's `__mon_yday`.
/// At most 366: nothing can overflow.
#[allow(clippy::arithmetic_side_effects)]
fn mon_yday(y: i64, m: i64) -> i64 {
    const NORMAL: [i64; 13] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
    let before = NORMAL
        .get(usize::try_from(m.saturating_sub(1)).unwrap_or(0))
        .copied()
        .unwrap_or(365);
    if is_leap(y) && m > 2 {
        before + 1
    } else {
        before
    }
}

/// The UTC year of an instant.
fn utc_year(t: i64) -> i64 {
    crate::time::civil_year(crate::time::Timestamp(t.saturating_mul(1_000_000)))
}

/// glibc's `compute_change`: the instant a change happens in `year`, the
/// change being in local time of the offset `offset`.
/// Years come from i64 microseconds (within about 300 000 years of 1970),
/// offsets and times of day from a zone file or a checked rule (within a
/// few days): every value stays far below 2^53.
#[allow(clippy::arithmetic_side_effects)]
fn change_at(c: &Change, offset: i64, year: i64) -> i64 {
    let mut t = if year > 1970 {
        let leaps = ((year - 1) / 4 - 1970 / 4) - ((year - 1) / 100 - 1970 / 100)
            + ((year - 1) / 400 - 1970 / 400);
        ((year - 1970) * 365 + leaps) * DAY
    } else {
        0
    };
    match c.date {
        Date::Julian1(d) => {
            t += (d - 1) * DAY;
            if d >= 60 && is_leap(year) {
                t += DAY;
            }
        }
        Date::Julian0(d) => t += d * DAY,
        Date::Month(m, n, d) => {
            t += mon_yday(year, m) * DAY;
            // Zeller's congruence: the weekday of the first of the month.
            let m1 = (m + 9) % 12 + 1;
            let yy0 = if m <= 2 { year - 1 } else { year };
            let (yy1, yy2) = (yy0 / 100, yy0 % 100);
            let mut dow = ((26 * m1 - 2) / 10 + 1 + yy2 + yy2 / 4 + yy1 / 4 - 2 * yy1) % 7;
            if dow < 0 {
                dow += 7;
            }
            let mut day = d - dow;
            if day < 0 {
                day += 7;
            }
            let days_in_month = mon_yday(year, m + 1) - mon_yday(year, m);
            for _ in 1..n {
                if day + 7 >= days_in_month {
                    break;
                }
                day += 7;
            }
            t += day * DAY;
        }
    }
    t - offset + c.secs
}

/// glibc's `__tz_compute` for one rule.
fn rule_offset(r: &Rule, t: i64) -> i64 {
    let Some((dst, start, end)) = r.dst else {
        return r.std;
    };
    let year = utc_year(t);
    let on = change_at(&start, r.std, year);
    let off = change_at(&end, dst, year);
    let in_dst = if on > off {
        t < off || t >= on
    } else {
        t >= on && t < off
    };
    if in_dst { dst } else { r.std }
}

// ---------------------------------------------------------------- POSIX rules

struct Cursor<'a> {
    s: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }

    fn bump(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.peek() == Some(b) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn number(&mut self) -> Option<i64> {
        let start = self.at;
        let mut n: i64 = 0;
        while let Some(b) = self.peek().filter(u8::is_ascii_digit) {
            n = n
                .saturating_mul(10)
                .saturating_add(i64::from(b.wrapping_sub(b'0')));
            self.bump();
        }
        (self.at > start).then_some(n)
    }

    /// A zone name: three or more letters, or `<...>` of letters, digits
    /// and signs.
    fn name(&mut self) -> bool {
        let start = self.at;
        while self.peek().is_some_and(|b| b.is_ascii_alphabetic()) {
            self.bump();
        }
        if self.at.saturating_sub(start) >= 3 {
            return true;
        }
        self.at = start;
        if !self.eat(b'<') {
            return false;
        }
        let inner = self.at;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-')
        {
            self.bump();
        }
        let len = self.at.saturating_sub(inner);
        self.eat(b'>') && len >= 3
    }

    /// `hh[:mm[:ss]]`, each part capped as glibc's `compute_offset` does.
    /// Capped at 24 h, 59 min and 59 s: nothing can overflow.
    #[allow(clippy::arithmetic_side_effects)]
    fn clock(&mut self) -> Option<i64> {
        let (hh, mm, ss) = self.parts()?;
        Some(hh.min(24) * 3600 + mm.min(59) * 60 + ss.min(59))
    }

    /// `hh[:mm[:ss]]` as three numbers, each below 65 536 as glibc's
    /// `%hu` reads them (a larger one is refused here).
    fn parts(&mut self) -> Option<(i64, i64, i64)> {
        let part = |c: &mut Self| c.number().filter(|n| *n < 65_536);
        let hh = part(self)?;
        let (mut mm, mut ss) = (0, 0);
        if self.eat(b':') {
            mm = part(self)?;
            if self.eat(b':') {
                ss = part(self)?;
            }
        }
        Some((hh, mm, ss))
    }

    /// The time of day of a change: not capped (POSIX allows up to 167 h).
    /// Each part is below 65 536 (`parts`), so the sum is below 65 536 *
    /// 3661, about 240 million: nothing can overflow.
    #[allow(clippy::arithmetic_side_effects)]
    fn time_of_day(&mut self) -> Option<i64> {
        let (hh, mm, ss) = self.parts()?;
        Some(hh * 3600 + mm * 60 + ss)
    }

    /// An offset, west of UTC positive as POSIX writes it, returned east.
    /// `clock` caps it at 24 h 59 min 59 s, so the sign cannot overflow it.
    #[allow(clippy::arithmetic_side_effects)]
    fn offset(&mut self) -> Option<i64> {
        let sign = if self.eat(b'-') {
            1
        } else {
            self.eat(b'+');
            -1
        };
        Some(sign * self.clock()?)
    }

    // Times of day are capped by `clock`: the negation cannot overflow.
    #[allow(clippy::arithmetic_side_effects)]
    fn change(&mut self) -> Option<Change> {
        let date = match self.peek()? {
            b'J' => {
                self.bump();
                let d = self.number()?;
                if !(1..=365).contains(&d) {
                    return None;
                }
                Date::Julian1(d)
            }
            b'M' => {
                self.bump();
                let m = self.number()?;
                if !self.eat(b'.') {
                    return None;
                }
                let n = self.number()?;
                if !self.eat(b'.') {
                    return None;
                }
                let d = self.number()?;
                if !(1..=12).contains(&m) || !(1..=5).contains(&n) || d > 6 {
                    return None;
                }
                Date::Month(m, n, d)
            }
            b if b.is_ascii_digit() => {
                let d = self.number()?;
                if d > 365 {
                    return None;
                }
                Date::Julian0(d)
            }
            _ => return None,
        };
        let secs = if self.eat(b'/') {
            let neg = self.eat(b'-');
            let s = self.time_of_day()?;
            if neg { -s } else { s }
        } else {
            2 * 3600
        };
        Some(Change { date, secs })
    }
}

/// A POSIX rule text, whole, or None.
/// Offsets are capped by `clock` and positions by the text: no overflow.
#[allow(clippy::arithmetic_side_effects)]
fn parse_rule(s: &str) -> Option<Rule> {
    let mut c = Cursor {
        s: s.as_bytes(),
        at: 0,
    };
    if !c.name() {
        return None;
    }
    let std = c.offset()?;
    if c.peek().is_none() {
        return Some(Rule { std, dst: None });
    }
    if !c.name() {
        return None;
    }
    let dst = match c.peek() {
        Some(b) if b == b'+' || b == b'-' || b.is_ascii_digit() => c.offset()?,
        _ => std + 3600,
    };
    let (start, end) = if c.peek().is_none() || (c.peek() == Some(b',') && c.s.len() == c.at + 1) {
        // No dates: the US rule, as glibc without a posixrules file.
        (
            Change {
                date: Date::Month(3, 2, 0),
                secs: 7200,
            },
            Change {
                date: Date::Month(11, 1, 0),
                secs: 7200,
            },
        )
    } else {
        if !c.eat(b',') {
            return None;
        }
        let start = c.change()?;
        if !c.eat(b',') {
            return None;
        }
        let end = c.change()?;
        if c.peek().is_some() {
            return None;
        }
        (start, end)
    };
    Some(Rule {
        std,
        dst: Some((dst, start, end)),
    })
}

// ---------------------------------------------------------------- TZif

fn be32(b: &[u8], at: usize) -> Option<i64> {
    let s: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(i64::from(i32::from_be_bytes(s)))
}

fn be64(b: &[u8], at: usize) -> Option<i64> {
    let s: [u8; 8] = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(i64::from_be_bytes(s))
}

fn count(b: &[u8], at: usize) -> Option<usize> {
    usize::try_from(be32(b, at)?).ok()
}

/// One TZif data block from `at`: the zone and where the block ends.
fn read_block(b: &[u8], at: usize, wide: bool) -> Option<(Zone, usize)> {
    if b.get(at..at.checked_add(4)?)? != b"TZif" {
        return None;
    }
    let h = at.checked_add(20)?;
    let field = |n: usize| count(b, h.checked_add(n)?);
    let (isutcnt, isstdcnt, leapcnt) = (field(0)?, field(4)?, field(8)?);
    let (timecnt, typecnt, charcnt) = (field(12)?, field(16)?, field(20)?);
    if typecnt == 0 {
        return None;
    }
    let tsize = if wide { 8 } else { 4 };
    let mut p = at.checked_add(44)?;
    let mut times = Vec::with_capacity(timecnt.min(b.len()));
    for i in 0..timecnt {
        let off = p.checked_add(i.checked_mul(tsize)?)?;
        times.push(if wide { be64(b, off)? } else { be32(b, off)? });
    }
    p = p.checked_add(timecnt.checked_mul(tsize)?)?;
    let idx = b.get(p..p.checked_add(timecnt)?)?;
    p = p.checked_add(timecnt)?;
    let mut types = Vec::with_capacity(typecnt.min(b.len()));
    for i in 0..typecnt {
        let off = p.checked_add(i.checked_mul(6)?)?;
        let utoff = be32(b, off)?;
        let isdst = *b.get(off.checked_add(4)?)? != 0;
        types.push((utoff, isdst));
    }
    p = p.checked_add(typecnt.checked_mul(6)?)?;
    p = p.checked_add(charcnt)?;
    p = p.checked_add(leapcnt.checked_mul(tsize.checked_add(4)?)?)?;
    p = p.checked_add(isstdcnt)?.checked_add(isutcnt)?;
    if p > b.len() {
        return None;
    }
    let mut transitions = Vec::with_capacity(timecnt.min(b.len()));
    for (t, i) in times.into_iter().zip(idx) {
        let i = usize::from(*i);
        if i >= typecnt {
            return None;
        }
        transitions.push((t, i));
    }
    Some((
        Zone {
            transitions,
            types,
            footer: None,
        },
        p,
    ))
}

fn parse_tzif(b: &[u8]) -> Option<Zone> {
    let version = *b.get(4)?;
    let (v1, end) = read_block(b, 0, false)?;
    if version < b'2' {
        return Some(v1);
    }
    let (mut zone, end) = read_block(b, end, true)?;
    // The footer: "\n<rule>\n". An empty rule is no rule.
    if b.get(end) == Some(&b'\n') {
        let rest = b.get(end.saturating_add(1)..).unwrap_or_default();
        if let Some(stop) = rest.iter().position(|c| *c == b'\n') {
            let text = std::str::from_utf8(rest.get(..stop).unwrap_or_default()).unwrap_or("");
            if !text.is_empty() {
                zone.footer = parse_rule(text);
            }
        }
    }
    Some(zone)
}

fn read_file(path: &Path) -> Option<Zone> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    let mut buf = Vec::new();
    f.take(MAX_FILE).read_to_end(&mut buf).ok()?;
    parse_tzif(&buf)
}

/// The zone a `TZ` value names (None: unset).
fn zone_for(tz: Option<&str>, tzdir: Option<&str>) -> Zone {
    let Some(tz) = tz else {
        return read_file(Path::new("/etc/localtime")).unwrap_or_else(Zone::utc);
    };
    if tz.is_empty() {
        return Zone::utc();
    }
    let name = tz.strip_prefix(':').unwrap_or(tz);
    if name.is_empty() {
        return Zone::utc();
    }
    let candidates: Vec<PathBuf> = if name.starts_with('/') {
        vec![PathBuf::from(name)]
    } else {
        tzdir
            .filter(|d| !d.is_empty())
            .into_iter()
            .chain(["/usr/share/zoneinfo", "/etc/zoneinfo"])
            .map(|d| Path::new(d).join(name))
            .collect()
    };
    if let Some(z) = candidates.iter().find_map(|p| read_file(p)) {
        return z;
    }
    parse_rule(name).map_or_else(Zone::utc, Zone::fixed_rule)
}

static LOCAL: OnceLock<Zone> = OnceLock::new();

/// The local zone of this process, read once.
pub fn local() -> &'static Zone {
    LOCAL.get_or_init(|| {
        let tz = std::env::var("TZ").ok();
        let dir = std::env::var("TZDIR").ok();
        zone_for(tz.as_deref(), dir.as_deref())
    })
}

/// The zone of a `TZ` value, for tests and the port check.
pub fn zone_of(tz: Option<&str>, tzdir: Option<&str>) -> Zone {
    zone_for(tz, tzdir)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        let cet = parse_rule("CET-1CEST,M3.5.0,M10.5.0/3").unwrap_or(Rule { std: 0, dst: None });
        assert_eq!(cet.std, 3600);
        let z = Zone::fixed_rule(cet);
        // 2026-03-29 01:00 UTC: CEST begins.
        assert_eq!(z.offset(1_774_746_000 - 1), 3600);
        assert_eq!(z.offset(1_774_746_000), 7200);
        // 2026-10-25 01:00 UTC: back to CET.
        assert_eq!(z.offset(1_792_890_000 - 1), 7200);
        assert_eq!(z.offset(1_792_890_000), 3600);
        assert_eq!(parse_rule("<+0330>-3:30").map(|r| r.std), Some(12_600));
        assert_eq!(
            parse_rule("EST5EDT").and_then(|r| r.dst).map(|d| d.0),
            Some(-14_400)
        );
        assert!(parse_rule("Europe/Nowhere").is_none());
        assert!(parse_rule("AB1").is_none());
        assert_eq!(zone_of(Some(""), None).offset(0), 0);
    }
}
