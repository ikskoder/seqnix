//! The kernel, judged by kernel.org's own CVE records: which release of each
//! stable series carries the fix. Name-based scanners do not see the kernel,
//! and a pinned kernel is the one package an ordinary update does not move.

use crate::SourceError;
use crate::json::{Map, Value};
use crate::time::{Timestamp, parse_iso};
use crate::version::{series, vercmp};
use std::cmp::Ordering;

/// One "unaffected" range of a kernel.org record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    /// The first unaffected version (`6.18.33`), or `0` with `Lt` for "before
    /// the bug came in".
    pub lo: String,
    /// `6.18.*` (that series), `*` (every later release) or a version.
    pub hi: String,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `lessThan`
    Lt,
    /// `lessThanOrEqual`
    Le,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelVerdict {
    Affected,
    Unaffected,
    /// No ranges at all: the record says nothing usable.
    Unknown,
}

type Series = Option<(String, String)>;

fn owned(v: &str) -> Series {
    series(v).map(|(a, b)| (a.to_string(), b.to_string()))
}

/// For a `6.18.*` bound: `series()` of `6.18.0`, which may itself be None.
/// Compared with the version's series as a whole, so None equals None.
fn star_series(hi: &str) -> Option<Series> {
    hi.strip_suffix(".*")
        .map(|base| owned(&format!("{base}.0")))
}

/// Is `version` affected, and which release fixes its series, if any?
pub fn kernel_judge(ranges: &[Range], version: &str) -> (KernelVerdict, Option<String>) {
    if ranges.is_empty() {
        return (KernelVerdict::Unknown, None);
    }
    let mine = owned(version);
    let mut fixed = None;
    for r in ranges {
        if r.kind == Kind::Le && star_series(&r.hi).is_some_and(|s| s == mine) {
            fixed = Some(r.lo.clone());
        }
    }
    for r in ranges {
        if vercmp(version, &r.lo) == Ordering::Less {
            continue;
        }
        let unaffected = match r.kind {
            Kind::Lt => vercmp(version, &r.hi) == Ordering::Less,
            Kind::Le if r.hi == "*" => true,
            Kind::Le if r.hi.ends_with(".*") => star_series(&r.hi).is_some_and(|s| s == mine),
            Kind::Le => vercmp(version, &r.hi) != Ordering::Greater,
        };
        if unaffected {
            return (KernelVerdict::Unaffected, fixed);
        }
    }
    (KernelVerdict::Affected, fixed)
}

/// `^\d+(\.\d+)*(-rc\d+)?$` with ASCII digits only and no trailing newline
/// (Python's `\d` takes any script's digits, and its `$` a final newline).
fn kernel_version_ok(v: &str) -> bool {
    let (main, rc) = match v.split_once("-rc") {
        Some((m, n)) => (m, Some(n)),
        None => (v, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    main.split('.').all(digits) && rc.is_none_or(digits)
}

/// The first 20 characters, as Python's `[:20]`.
fn first20(s: &str) -> String {
    s.chars().take(20).collect()
}

/// A kernel.org CVE record to its "unaffected" ranges.
///
/// The record has two `affected` blocks: git commit ranges, and the one used
/// here with release versions. In it `{version: "6.18.33", lessThanOrEqual:
/// "6.18.*", status: "unaffected"}` means "the 6.18 series is fixed from
/// 6.18.33", `{version: "0", lessThan: "3.9"}` means "older than the commit
/// that introduced it", and `{version: "7.1", lessThanOrEqual: "*"}` is the
/// mainline release carrying the fix.
pub fn parse_kernel_record(data: &Value) -> Result<Vec<Range>, SourceError> {
    let affected = data
        .get("containers")
        .and_then(|c| c.get("cna"))
        .and_then(|c| c.get("affected"))
        .ok_or_else(|| SourceError("kernel.org record without an affected block".into()))?;
    let Some(affected) = affected.as_array() else {
        return Err(SourceError(
            "kernel.org record: affected is not a list".into(),
        ));
    };
    let mut ranges = Vec::new();
    for block in affected {
        let Some(block) = block.as_object() else {
            continue;
        };
        let Some(versions) = versions_of(block)? else {
            continue;
        };
        for v in versions {
            let Some(v) = v.as_object() else { continue };
            if v.get("status").and_then(Value::as_str) != Some("unaffected")
                || v.get("versionType").and_then(Value::as_str) == Some("git")
            {
                continue;
            }
            let Some(lo) = v.get("version").and_then(Value::as_str) else {
                continue;
            };
            if !kernel_version_ok(lo) {
                continue;
            }
            if let Some(hi) = v.get("lessThan").and_then(Value::as_str) {
                ranges.push(Range {
                    lo: lo.to_string(),
                    hi: first20(hi),
                    kind: Kind::Lt,
                });
            } else if let Some(hi) = v.get("lessThanOrEqual").and_then(Value::as_str) {
                ranges.push(Range {
                    lo: lo.to_string(),
                    hi: first20(hi),
                    kind: Kind::Le,
                });
            }
        }
    }
    Ok(ranges)
}

/// The `versions` of a block as a loop over them sees it: a missing or
/// false value is no versions, a string or an object is iterated by
/// characters or keys (none of them an object, so nothing comes of them),
/// and a number or `true` cannot be iterated at all: that record fails.
fn versions_of(block: &crate::json::Map) -> Result<Option<&[Value]>, SourceError> {
    match block.get("versions") {
        None | Some(Value::Null | Value::Bool(false) | Value::String(_) | Value::Object(_)) => {
            Ok(None)
        }
        Some(Value::Array(a)) => Ok(Some(a)),
        Some(Value::Number(n)) if n.as_f64() == Some(0.0) => Ok(None),
        Some(Value::Bool(true) | Value::Number(_)) => Err(SourceError(
            "kernel.org record: versions is not a list".into(),
        )),
    }
}

pub const KERNEL_URL: &str =
    "https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/";

/// The URL of the kernel.org record of `cve`.
pub fn kernel_url(cve: &str) -> String {
    let year = cve.split('-').nth(1).unwrap_or_default();
    format!("{KERNEL_URL}{year}/{cve}.json")
}

/// Ranges as the state file holds them: `[lo, hi, "lt"|"le"]`.
pub fn ranges_to_value(ranges: &[Range]) -> Value {
    Value::Array(
        ranges
            .iter()
            .map(|r| {
                let kind = if r.kind == Kind::Lt { "lt" } else { "le" };
                Value::from(vec![
                    r.lo.as_str().into(),
                    r.hi.as_str().into(),
                    kind.into(),
                ])
            })
            .collect(),
    )
}

/// The ranges of a stored record. A damaged one is an error.
pub fn ranges_from_value(v: &Value) -> Result<Vec<Range>, SourceError> {
    let bad = || SourceError("the local kernel.org copy is damaged".into());
    v.as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|r| match r.as_array() {
            Some([Value::String(lo), Value::String(hi), Value::String(kind)]) => Ok(Range {
                lo: lo.clone(),
                hi: hi.clone(),
                kind: if kind == "lt" { Kind::Lt } else { Kind::Le },
            }),
            _ => Err(bad()),
        })
        .collect()
}

/// What `sync_kernel` needs from outside: a record by URL (status and
/// JSON), and the pause between requests.
pub struct Fetch<'a> {
    pub get: &'a mut dyn FnMut(&str) -> crate::http::JsonAnswer,
    pub pause: &'a mut dyn FnMut(),
    /// Before each record is asked for: its place among the records of
    /// KEV's kernel entries and their number (records read recently are
    /// skipped, so the count may jump).
    pub progress: &'a mut dyn FnMut(usize, usize),
}

fn hours_since(fetched: Option<&Value>, now: Timestamp) -> Option<i64> {
    let t = fetched.and_then(Value::as_str).and_then(parse_iso)?;
    Some(now.0.saturating_sub(t.0).div_euclid(3_600_000_000))
}

/// A record kernel.org returned is read again once it is this many hours
/// old, every one of them alike: a backport can land later and add a fixed
/// version for a series. Which records are read again never depends on this
/// machine's kernels (re-reading only those that affect them told kernel.org
/// which exploited bugs are open here). 18 and not 24: a check is due every
/// 20 hours. 37 records of about 12 KB each are some 450 KB a day.
pub const REREAD_HOURS: i64 = 18;
/// A record kernel.org says it does not have (another CNA assigned the CVE)
/// is asked for again after this many hours, 30 days.
const ASK_404_AGAIN_HOURS: i64 = 30 * 24;
/// A record that could not be read again is used for this long after it was
/// last read, 90 days (what every record was trusted for before they were
/// all read daily); after that the source fails.
const KEPT_HOURS: i64 = 90 * 24;
/// After this many records in a row that could not be had, no more are
/// asked for in this run.
const GIVE_UP_AFTER: usize = 3;

/// What a sync of the kernel records found: the KEV entries about the
/// kernel, and how many kept records were used because reading them again
/// failed.
pub struct Synced {
    pub wanted: Vec<String>,
    pub kept: usize,
}

/// Fetch kernel.org records for the KEV kernel entries into `cache` (the
/// caller saves it whatever the outcome). Even one record that could not be
/// had fails the source: the missing record may be exactly the one that is
/// exploited. A record read before and younger than [`KEPT_HOURS`] is used
/// when reading it again fails.
pub fn sync_kernel(
    kev: &Value,
    cache: &mut Map,
    now: Timestamp,
    fetch: &mut Fetch,
) -> Result<Synced, SourceError> {
    let damaged = || SourceError("the local kernel.org copy is damaged".into());
    let wanted: Vec<String> = kev
        .get("entries")
        .and_then(Value::as_object)
        .ok_or_else(|| SourceError("the local KEV copy is damaged".into()))?
        .iter()
        .filter(|(_, e)| {
            let text = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or_default();
            text("product").to_lowercase().contains("kernel")
                && matches!(text("vendor"), "Linux" | "Android")
        })
        .map(|(cve, _)| cve.to_string())
        .collect();
    if !cache.contains_key("records") {
        cache.insert("records".into(), Value::Object(Map::new()));
    }
    let now_s = now.iso();
    let mut errors = 0usize;
    let mut kept = 0usize;
    // Failures in a row: after [`GIVE_UP_AFTER`] kernel.org is taken as
    // down for this run, nothing more is asked, and the kept records stand
    // in (a server that hangs cost up to 37 times the time limit of a
    // request, longer than the unit may run).
    let mut in_a_row = 0usize;
    let mut sorted = wanted.clone();
    sorted.sort();
    let mut first = true;
    for (place, cve) in sorted.iter().enumerate() {
        let recs = cache
            .get("records")
            .and_then(Value::as_object)
            .ok_or_else(damaged)?;
        let rec = recs.get(cve.as_str());
        let mut refetch = rec.is_none();
        // Young enough to stand in when reading it again fails.
        let mut usable = false;
        // An empty record counts as no record.
        if let Some(rec) = rec.filter(|r| r.as_object().is_none_or(|m| !m.is_empty())) {
            let rec_map = rec.as_object().ok_or_else(damaged)?;
            let age = hours_since(rec_map.get("fetched"), now);
            let http = rec_map.get("http").ok_or_else(damaged)?.as_i64();
            // A record dated ahead of the clock is read again.
            let again_after = if http == Some(404) {
                ASK_404_AGAIN_HOURS
            } else {
                REREAD_HOURS
            };
            refetch = age.is_none_or(|a| !(0..again_after).contains(&a));
            if http == Some(200) {
                ranges_from_value(rec_map.get("ranges").ok_or_else(damaged)?)?;
            }
            usable = matches!(http, Some(200 | 404))
                && age.is_some_and(|a| (0..KEPT_HOURS).contains(&a));
        }
        if !refetch {
            continue;
        }
        if in_a_row >= GIVE_UP_AFTER {
            if usable {
                kept = kept.saturating_add(1);
            } else {
                errors = errors.saturating_add(1);
            }
            continue;
        }
        (fetch.progress)(place.saturating_add(1), sorted.len());
        if !first {
            (fetch.pause)();
        }
        first = false;
        let record = match (fetch.get)(&kernel_url(cve)) {
            Ok((200, data)) => match parse_kernel_record(&data.unwrap_or(Value::Null)) {
                Ok(ranges) => Some((200, ranges_to_value(&ranges))),
                Err(_) => None,
            },
            // Assigned by another CNA: kernel.org has no record of it.
            Ok((404, _)) => Some((404, Value::Array(Vec::new()))),
            _ => None,
        };
        let Some((http, ranges)) = record else {
            in_a_row = in_a_row.saturating_add(1);
            if usable {
                kept = kept.saturating_add(1);
            } else {
                errors = errors.saturating_add(1);
            }
            continue;
        };
        in_a_row = 0;
        let mut r = Map::new();
        r.insert("http".into(), Value::from(http));
        r.insert("ranges".into(), ranges);
        r.insert("fetched".into(), now_s.as_str().into());
        if let Some(recs) = cache.get_mut("records").and_then(Value::as_object_mut) {
            recs.insert(cve.clone(), Value::Object(r));
        }
    }
    cache.insert("schema".into(), Value::from(crate::kev::SCHEMA));
    let recs = cache
        .get("records")
        .and_then(Value::as_object)
        .ok_or_else(damaged)?;
    let missing = wanted.iter().filter(|c| !recs.contains_key(c)).count();
    if errors > 0 || missing > 0 {
        return Err(SourceError(format!(
            "kernel.org did not return records: {} of {}",
            errors.max(missing),
            wanted.len()
        )));
    }
    Ok(Synced { wanted, kept })
}

#[cfg(test)]
mod tests {
    use super::*;
    use KernelVerdict::{Affected, Unaffected, Unknown};

    fn r(lo: &str, hi: &str, kind: Kind) -> Range {
        Range {
            lo: lo.to_string(),
            hi: hi.to_string(),
            kind,
        }
    }

    // The selftest cases of the first version, one for one.
    #[test]
    fn selftest_cases() {
        let kr = [
            r("0", "3.9", Kind::Lt),
            r("6.12.91", "6.12.*", Kind::Le),
            r("6.18.33", "6.18.*", Kind::Le),
            r("7.1", "*", Kind::Le),
        ];
        let s = |v: &str| Some(v.to_string());
        assert_eq!(
            kernel_judge(&kr, "6.18.59"),
            (Unaffected, s("6.18.33")),
            "fixed in series"
        );
        assert_eq!(
            kernel_judge(&kr, "6.18.30"),
            (Affected, s("6.18.33")),
            "before fix"
        );
        assert_eq!(
            kernel_judge(&kr, "6.17.9"),
            (Affected, None),
            "series without a fix"
        );
        assert_eq!(
            kernel_judge(&kr, "7.2.1"),
            (Unaffected, None),
            "past mainline fix"
        );
        assert_eq!(
            kernel_judge(&kr, "3.8.0"),
            (Unaffected, None),
            "before the bug"
        );
        assert_eq!(kernel_judge(&[], "6.18.59"), (Unknown, None), "no data");
        assert_eq!(
            kernel_judge(&[r("6.13-rc3", "*", Kind::Le)], "6.18.59"),
            (Unaffected, None),
            "mainline fix named by an rc"
        );
    }
}
