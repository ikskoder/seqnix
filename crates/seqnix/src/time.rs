//! Time in UTC: parsing the timestamps the feeds and the state files carry,
//! formatting them back, and "3 days ago". The local zone is in `tz.rs`.
//!
//! Parsing follows Python's `datetime.fromisoformat` after every `Z` became
//! `+00:00`, for the forms the data uses: a date (`2026-10-25`), a date and
//! time with `T` or a space, minutes or seconds, a fraction of a second,
//! and `Z`, `+00:00` or `+0000`. Anything else is None.

use std::time::{SystemTime, UNIX_EPOCH};

/// Microseconds since 1970-01-01T00:00:00Z.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub i64);

const MICROS_PER_SEC: i64 = 1_000_000;
const SECS_PER_DAY: i64 = 86_400;

impl Timestamp {
    /// Now. A clock before 1970 (it happens on a machine without a battery
    /// right after boot) reads as 1970.
    pub fn now() -> Timestamp {
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        Timestamp(micros)
    }

    /// Whole seconds, rounded down.
    pub fn secs(self) -> i64 {
        self.0.div_euclid(MICROS_PER_SEC)
    }

    /// `2026-11-14T08:24:00Z`, seconds only.
    pub fn iso(self) -> String {
        let secs = self.secs();
        let (y, m, d) = civil_from_days(secs.div_euclid(SECS_PER_DAY));
        let tod = secs.rem_euclid(SECS_PER_DAY);
        let (hh, mm, ss) = (tod / 3600, (tod % 3600) / 60, tod % 60);
        // The year unpadded, as glibc's strftime("%Y") writes it below 1000.
        format!("{y}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// The UTC year of a time.
pub fn civil_year(t: Timestamp) -> i64 {
    civil_from_days(t.secs().div_euclid(SECS_PER_DAY)).0
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Accept the exact date a server sends, including a matching weekday.
pub fn parse_http_date(s: &str) -> Option<Timestamp> {
    let name = s.get(8..11)?;
    let month = MONTHS.iter().position(|m| *m == name)?.checked_add(1)?;
    let t = parse_iso(&format!(
        "{}-{month:02}-{}T{}Z",
        s.get(12..16)?,
        s.get(5..7)?,
        s.get(17..25)?
    ))?;
    (http_date(t)? == s).then_some(t)
}

/// An HTTP date (RFC 9110 IMF-fixdate): `Www, DD Mmm YYYY HH:MM:SS GMT`.
/// None outside the years 1 to 9999.
pub fn http_date(t: Timestamp) -> Option<String> {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let secs = t.secs();
    let days = secs.div_euclid(SECS_PER_DAY);
    let (y, m, d, hh, mm) = civil_minute(secs);
    if !(1..=9999).contains(&y) {
        return None;
    }
    let ss = secs.rem_euclid(60);
    let wd = DAYS.get(usize::try_from(days.rem_euclid(7)).ok()?)?;
    let mon = MONTHS.get(usize::try_from(m.checked_sub(1)?).ok()?)?;
    Some(format!(
        "{wd}, {d:02} {mon} {y:04} {hh:02}:{mm:02}:{ss:02} GMT"
    ))
}

/// January 1 of a year, 00:00 UTC.
pub fn year_start(y: i64) -> Timestamp {
    Timestamp(
        days_from_civil(y.clamp(1, 9999), 1, 1)
            .saturating_mul(SECS_PER_DAY)
            .saturating_mul(MICROS_PER_SEC),
    )
}

/// Days since 1970-01-01 of a valid date with year 1..=9999 (H. Hinnant's
/// `days_from_civil`). The arithmetic cannot overflow in that range: every
/// intermediate value stays below 4 million.
#[allow(clippy::arithmetic_side_effects)]
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a day number (H. Hinnant's `civil_from_days`). Every
/// intermediate value is at most the argument plus 719 468 or a fraction of
/// it times 400 or 153 over 5, so for day numbers from i64 microseconds
/// (about ±107 million) or seconds (about ±1.1e14) nothing overflows.
#[allow(clippy::arithmetic_side_effects)]
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Seconds of a clock time whose parts were checked (hours 0..=23, minutes
/// and seconds 0..=59): at most 86 399, nothing can overflow.
#[allow(clippy::arithmetic_side_effects)]
fn clock_secs(h: i64, m: i64, s: i64) -> i64 {
    h * 3600 + m * 60 + s
}

/// Exactly `n` ASCII digits as a number, and the rest of the string.
fn digits(s: &str, n: usize) -> Option<(i64, &str)> {
    let head = s.get(..n)?;
    if head.len() != n || !head.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((head.parse().ok()?, s.get(n..)?))
}

/// Python's `str.strip()` whitespace: Rust's set plus U+001C to U+001F.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `HH[:?MM[:?SS[{.,}fff[fff]]]]` as CPython's `_parse_hh_mm_ss_ff`: the
/// separator after the hours decides whether the others are there, a
/// fraction is taken to six digits (more are dropped). Ranges are not
/// checked here, as in CPython: the caller does.
fn hh_mm_ss_ff(t: &str) -> Option<[i64; 4]> {
    let mut comps = [0i64; 4];
    let mut rest = t;
    let mut has_sep = false;
    for i in 0..3 {
        let (v, r) = digits(rest, 2)?;
        if let Some(slot) = comps.get_mut(i) {
            *slot = v;
        }
        rest = r;
        if i == 0 {
            has_sep = rest.starts_with(':');
        }
        if rest.is_empty() || i >= 2 {
            break;
        }
        if has_sep {
            rest = rest.strip_prefix(':')?;
        }
    }
    if !rest.is_empty() {
        let frac = rest.strip_prefix('.').or_else(|| rest.strip_prefix(','))?;
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let six: String = frac.chars().chain(std::iter::repeat('0')).take(6).collect();
        if let Some(slot) = comps.get_mut(3) {
            *slot = six.parse().ok()?;
        }
    }
    Some(comps)
}

/// A timestamp as the feeds and the state files write it, or None.
///
/// Strip, every `Z` becomes `+00:00`, then `datetime.fromisoformat`
/// (CPython 3.13, `_pydatetime.py`), and a time without a zone is UTC. Not
/// implemented, so None here though CPython reads a date from them: ISO
/// week dates (`2026-W46-5`) and the 7-character forms, which no feed or
/// state file uses.
pub fn parse_iso(s: &str) -> Option<Timestamp> {
    let s = s.trim_matches(py_space).replace('Z', "+00:00");
    if s.chars().count() < 7 {
        return None;
    }
    // The date: YYYY-MM-DD (separator at 10) or YYYYMMDD (separator at 8).
    let (y, after_year) = digits(&s, 4)?;
    let (m, d, sep_at) = if let Some(r) = after_year.strip_prefix('-') {
        if r.starts_with('W') {
            return None;
        }
        let (m, r) = digits(r, 2)?;
        let (d, _) = digits(r.strip_prefix('-')?, 2)?;
        (m, d, 10usize)
    } else {
        if after_year.starts_with('W') {
            return None;
        }
        let (m, r) = digits(after_year, 2)?;
        let (d, _) = digits(r, 2)?;
        (m, d, 8)
    };
    if y < 1 || !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return None;
    }
    // Whatever single character stands at the separator position is skipped.
    let tail: String = s.chars().skip(sep_at.checked_add(1)?).collect();
    let (mut clock, mut offset) = ([0i64; 4], 0i64);
    if !tail.is_empty() {
        if tail.len() < 2 || !tail.is_ascii() {
            return None;
        }
        // The zone starts at the first "-", else the first "+" (CPython looks
        // for them in that order).
        let tz_pos = tail.find('-').or_else(|| tail.find('+'));
        let time = tz_pos.and_then(|p| tail.get(..p)).unwrap_or(&tail);
        clock = hh_mm_ss_ff(time)?;
        if let Some(p) = tz_pos {
            let negative = tail.get(p..p.checked_add(1)?) == Some("-");
            let tz = tail.get(p.checked_add(1)?..)?;
            if matches!(tz.len(), 0 | 1 | 3) {
                return None;
            }
            let [zh, zm, zs, zf] = hh_mm_ss_ff(tz)?;
            // timezone() takes any offset strictly inside a day, minutes and
            // seconds above 59 included.
            let micros = zh
                .checked_mul(3600)?
                .checked_add(zm.checked_mul(60)?)?
                .checked_add(zs)?
                .checked_mul(MICROS_PER_SEC)?
                .checked_add(zf)?;
            if micros >= SECS_PER_DAY.checked_mul(MICROS_PER_SEC)? {
                return None;
            }
            offset = if negative {
                micros.checked_neg()?
            } else {
                micros
            };
        }
    }
    let [hh, mm, ss, micros] = clock;
    if hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let day_secs = days_from_civil(y, m, d).checked_mul(SECS_PER_DAY)?;
    let local = day_secs
        .checked_add(clock_secs(hh, mm, ss))?
        .checked_mul(MICROS_PER_SEC)?
        .checked_add(micros)?;
    Some(Timestamp(local.checked_sub(offset)?))
}

/// Year, month, day, hour and minute of a count of seconds since 1970 (a
/// local time: UTC seconds plus the offset). The day number is at most
/// i64::MAX / 86 400, about 1.1e14, and `civil_from_days` stays within
/// a few times its argument for any day number that far from i64's bounds;
/// the time of day is 0 to 86 399.
#[allow(clippy::arithmetic_side_effects)]
pub fn civil_minute(secs: i64) -> (i64, i64, i64, i64, i64) {
    let (y, m, d) = civil_from_days(secs.div_euclid(SECS_PER_DAY));
    let tod = secs.rem_euclid(SECS_PER_DAY);
    (y, m, d, tod / 3600, (tod % 3600) / 60)
}

/// "1 finding", "3 findings".
pub fn count(n: i64, word: &str) -> String {
    if n == 1 {
        format!("{n} {word}")
    } else {
        format!("{n} {word}s")
    }
}

/// "5 minutes ago", "3 hours ago", "2 days ago", "never":
/// minutes below 90 minutes, hours below 48 hours, rounded down, and a time
/// in the future gives a negative number.
pub fn ago(s: &str, now: Timestamp) -> String {
    let Some(t) = parse_iso(s) else {
        return "never".to_string();
    };
    let micros = now.0.saturating_sub(t.0);
    let (minute, hour, day) = (
        60 * MICROS_PER_SEC,
        3600 * MICROS_PER_SEC,
        SECS_PER_DAY * MICROS_PER_SEC,
    );
    if micros < 5400 * MICROS_PER_SEC {
        count(micros.div_euclid(minute), "minute") + " ago"
    } else if micros < 172_800 * MICROS_PER_SEC {
        count(micros.div_euclid(hour), "hour") + " ago"
    } else {
        count(micros.div_euclid(day), "day") + " ago"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_dates() {
        assert_eq!(
            parse_http_date("Sun, 15 Dec 2126 15:10:00 GMT"),
            parse_iso("2126-12-15T15:10:00Z")
        );
        assert_eq!(parse_http_date("Sun, 31 Feb 2126 15:10:00 GMT"), None);
        assert_eq!(parse_http_date("Sun, 15 Dec 2126 15:10:00 PST"), None);
        let at = |iso: &str| parse_iso(iso).and_then(http_date);
        assert_eq!(
            at("2126-11-27T18:03:12Z").as_deref(),
            Some("Wed, 27 Nov 2126 18:03:12 GMT")
        );
        assert_eq!(
            at("0001-01-01T00:00:00Z").as_deref(),
            Some("Mon, 01 Jan 0001 00:00:00 GMT")
        );
        assert_eq!(
            at("2124-02-29T23:59:59Z").as_deref(),
            Some("Tue, 29 Feb 2124 23:59:59 GMT")
        );
        assert_eq!(
            at("9999-12-31T23:59:59Z").as_deref(),
            Some("Fri, 31 Dec 9999 23:59:59 GMT")
        );
    }

    fn p(s: &str) -> Option<String> {
        parse_iso(s).map(Timestamp::iso)
    }

    #[test]
    fn forms_in_the_data() {
        assert_eq!(
            p("2026-11-15T14:38:15.957368Z").as_deref(),
            Some("2026-11-15T14:38:15Z"),
            "tracker"
        );
        assert_eq!(
            p("2026-10-25").as_deref(),
            Some("2026-10-25T00:00:00Z"),
            "KEV dateAdded"
        );
        assert_eq!(
            p("2026-11-14T00:00:00+0000").as_deref(),
            Some("2026-11-14T00:00:00Z"),
            "EPSS score_date"
        );
        assert_eq!(
            p("2026-11-14T07:20:00Z").as_deref(),
            Some("2026-11-14T07:20:00Z"),
            "own state"
        );
        assert_eq!(
            p("2026-11-14T09:20:00+02:00").as_deref(),
            Some("2026-11-14T07:20:00Z"),
            "offset"
        );
        assert_eq!(
            p(" 2026-11-14 07:20 ").as_deref(),
            Some("2026-11-14T07:20:00Z"),
            "space, minutes"
        );
    }

    #[test]
    fn refused() {
        for s in [
            "",
            "2026-13-01",
            "2026-02-30",
            "2025-02-29",
            "2026-11-14T24:00",
            "2026-11-14T07:20:00+2400",
            "2026/11/14",
            "x",
            "0000-01-01",
            "2026-11-14T7",
        ] {
            assert_eq!(parse_iso(s), None, "{s:?}");
        }
        assert!(parse_iso("2024-02-29").is_some(), "a leap day");
        assert_eq!(
            p("2026-11-14T07").as_deref(),
            Some("2026-11-14T07:00:00Z"),
            "hours alone"
        );
    }

    #[test]
    fn calendar_round_trip() {
        for days in [-719_162, -1, 0, 1, 365, 10_957, 20_770, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "{days} -> {y}-{m}-{d}");
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-719_162), (1, 1, 1));
        assert_eq!(civil_from_days(2_932_896), (9999, 12, 31));
    }

    #[test]
    fn ago_steps() {
        let now = parse_iso("2026-11-14T12:00:00Z").unwrap_or(Timestamp(0));
        assert_eq!(ago("2026-11-14T11:59:00Z", now), "1 minute ago");
        assert_eq!(ago("2026-11-14T10:31:00Z", now), "89 minutes ago");
        assert_eq!(ago("2026-11-14T10:30:00Z", now), "1 hour ago");
        let back = |secs: i64| Timestamp(now.0 - secs * MICROS_PER_SEC).iso();
        assert_eq!(ago(&back(172_799), now), "47 hours ago");
        assert_eq!(ago(&back(172_800), now), "2 days ago");
        assert_eq!(ago("2026-11-14T12:00:30Z", now), "-1 minutes ago");
        assert_eq!(ago("garbage", now), "never");
    }
}
