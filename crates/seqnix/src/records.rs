//! CVE records, read directly: the versions a project itself names.
//!
//! The tracker turns a CVE record into `version_constraints` once, when it
//! opens an issue, and never again (checked: an issue whose record gained
//! the upstream range two months later still has none). It also
//! drops `defaultStatus`. So a record that the upstream project completed
//! later, or one that only a distribution described, leaves the tracker's
//! verdict at "unknown".
//!
//! This source asks the CVE Program's API for those records and judges the
//! installed version against the project's own entry. What holds:
//!
//! - **The requests never depend on what is installed.** The records asked
//!   for are every CVE of the tracker copy whose constraints give no range
//!   ([`wanted`]), whatever is installed: two machines with the same tracker
//!   copy send the same requests, in the same order.
//! - **Distribution builds are not upstream versions.** An entry of a
//!   distribution (Red Hat's `0:3.6.5-3.el10_2.20`, `versionType: rpm`)
//!   describes that distribution's patched build and is dropped.
//! - **Only the package's own entry may lower.** An entry lowers a verdict
//!   only when its product, package name or repository is the installed
//!   package's name and it comes from the record's author (CNA). An entry
//!   that only matches the tracker's product name, or that a third party
//!   added (ADP), may only raise.
//! - **It only resolves, it never overrules.** A record answer of "affected"
//!   raises any verdict. "Not affected" replaces only the tracker's
//!   "unknown". A tracker "affected" is never lowered.
//! - **"Unknown" stays unknown.** Items of a status other than affected or
//!   unaffected, git hashes, wildcards in an affected range, single named
//!   versions (examples) and a missing `defaultStatus` never lower anything.
//!
//! The copy lives in the state directory (`cverecords.json`): findings
//! depend on it. A record is fetched again after [`REFRESH_DAYS`], put off
//! by up to two more days by its id ([`SPREAD_DAYS`]): the records of one
//! run do not all come due on one day a week later, which once made a
//! check ask for 150 records in a row. A CVE numbered two years or more
//! before the current one waits [`OLD_REFRESH_DAYS`] instead.

use crate::SourceError;
use crate::http::JsonAnswer;
use crate::json::{Map, Value};
use crate::text::clean;
use crate::time::{Timestamp, parse_iso};
use crate::version::{Constraint, Op, Verdict, holds, judge, parse_constraint, plausible_version};
use std::cmp::Ordering;
use std::collections::BTreeSet;

/// The CVE Program's record API. One record per request.
pub const RECORD_URL: &str = "https://cveawg.mitre.org/api/cve/";
/// In the state directory.
pub const RECORDS_FILE: &str = "cverecords.json";
/// The status row.
pub const RECORDS_ROW: &str = "CVE records";
/// A record is asked for again after this many days.
pub const REFRESH_DAYS: i64 = 7;
/// A record of a CVE numbered two years or more before this one (its id's
/// year): asked for again after this many days. The copy keeps every CVE
/// the tracker ever named, so a weekly round grew with every month of use,
/// and the old records are the ones that rarely change.
pub const OLD_REFRESH_DAYS: i64 = 30;
/// A record's refresh is put off by 0 to this minus one days, by its id.
pub const SPREAD_DAYS: i64 = 3;
/// Requests between two saves of the copy in progress: a run that is
/// stopped (the unit's time limit, Ctrl+C) keeps what it fetched.
pub const SAVE_EVERY: usize = 25;
/// Requests in one run, a safety ceiling only: a run asks for everything
/// that is missing or due, and this keeps a tracker that suddenly brings
/// thousands of new CVEs well inside the unit's time limit of 45 minutes
/// (about 0.6 s a request, a new connection each, no pause). The rest
/// waits for the next run.
pub const MAX_PER_RUN: usize = 1000;
/// Requests in flight at once with a batch fetcher: 10 at about 0.6 s
/// each is under 1000 a minute, 4% of the 25 000 the service allows.
pub const AT_ONCE: usize = 10;
/// Records in a row that cannot be read: the service is not answering
/// with records, the run stops.
const MAX_UNREADABLE_IN_A_ROW: usize = 3;
/// The shape of the copy. A copy of another shape is dropped, not read.
/// 2: entries for other systems only are left out (`other_systems_only`).
pub const FORMAT: i64 = 2;
/// Larger than any real record (the largest have a few hundred entries).
pub const MAX_RECORD_BYTES: u64 = 8 << 20;
/// More entries or items than this: the record is kept as unreadable.
const MAX_ENTRIES: usize = 200;
const MAX_ITEMS: usize = 400;
const DAY: i64 = 86_400_000_000;

/// Vendors that are distributions: their entries describe their own builds.
/// Matched on the vendor folded to letters and digits.
const DISTRO_VENDORS: [&str; 22] = [
    "redhat",
    "suse",
    "opensuse",
    "debian",
    "ubuntu",
    "canonical",
    "fedora",
    "fedoraproject",
    "almalinux",
    "rockylinux",
    "rocky",
    "centos",
    "oraclelinux",
    "amazonlinux",
    "alpinelinux",
    "archlinux",
    "openeuler",
    "azurelinux",
    "cblmariner",
    "wolfi",
    "chainguard",
    "photonos",
];

/// `versionType` values of distribution packages.
const DISTRO_TYPES: [&str; 7] = ["rpm", "deb", "dpkg", "apk", "ebuild", "alpm", "pacman"];

/// `versionType` values whose versions read as ordinary version numbers.
const VERSION_TYPES: [&str; 8] = [
    "", "semver", "custom", "maven", "python", "pypi", "release", "version",
];

/// Lower bounds that mean "from the first version".
const NO_LOWER: [&str; 7] = ["", "0", "*", "unspecified", "n/a", "0.0", "0.0.0"];

fn damaged() -> SourceError {
    SourceError("the local copy of the CVE records is damaged".into())
}

fn format_changed() -> SourceError {
    SourceError("the format of the CVE record API changed".into())
}

/// Lowercase ASCII letters and digits only: how names are compared.
pub fn fold(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// `CVE-YYYY-NNNN...`: the only ids that are ever put into a request.
pub fn is_cve_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, num)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=8).contains(&num.len())
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// Does every product give a range: `*`, or a clause with an
/// ordering operator. Single named versions and unreadable texts do not,
/// and a list with an "affected" constraint the reader could not read (no
/// text, `tracker.rs`) or a constraint of status "unknown" gives none
/// whatever else it holds.
fn gives_range(ap: &Value) -> bool {
    let Some(prods) = ap.as_array() else {
        return false;
    };
    // A constraint the tracker reader could not read (kept with no text),
    // or one of status "unknown": the readable ones next to it are not the
    // whole range, so the record is asked for too.
    let unreadable = prods.iter().any(|p| {
        let Some([_, Value::Array(cons), ..]) = p.as_array() else {
            return false;
        };
        cons.iter().any(|c| {
            matches!(c.as_array(), Some([Value::String(st), text]) if st == "unknown" || (st == "affected" && !matches!(text, Value::String(_))))
        })
    });
    !unreadable
        && !prods.is_empty()
        && prods.iter().all(|p| {
            let Some([_, Value::Array(cons), ..]) = p.as_array() else {
                return false;
            };
            cons.iter().any(|c| match c.as_array() {
                Some([Value::String(st), Value::String(text)]) if st == "affected" => {
                    match parse_constraint(text) {
                        Some(Constraint::Any) => true,
                        Some(Constraint::Clauses(cl)) => cl.iter().any(|(op, _)| *op != Op::Eq),
                        None => false,
                    }
                }
                _ => false,
            })
        })
}

/// The records to keep: every CVE of the tracker copy whose constraints give
/// no range. Computed from the tracker copy alone, never from what is
/// installed, so the requests are the same on every machine.
pub fn wanted(issues: &Map) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for it in issues.values() {
        let Some(sugs) = it.get("sug").and_then(Value::as_array) else {
            continue;
        };
        for s in sugs {
            let Some(cve) = s.get("cve").and_then(Value::as_str) else {
                continue;
            };
            if is_cve_id(cve) && !s.get("ap").is_some_and(gives_range) {
                out.insert(cve.to_string());
            }
        }
    }
    out
}

/// A string field, cleaned and capped, "" when absent or not text.
fn field(m: &Map, key: &str, limit: usize) -> String {
    m.get(key)
        .and_then(Value::as_str)
        .map(|s| clean(s, limit))
        .unwrap_or_default()
}

/// A field that is absent (None) or text (Some), anything else an error.
fn opt_text(m: &Map, key: &str) -> Result<Option<String>, ()> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(clean(s, 80))),
        Some(_) => Err(()),
    }
}

/// Version strings of a distribution build: an epoch, or a release suffix.
fn distro_version(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    let epoch = l
        .split_once(':')
        .is_some_and(|(e, _)| !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()));
    let el = l.match_indices(".el").any(|(i, _)| {
        l.get(i.saturating_add(3)..)
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    });
    let fc = l.match_indices(".fc").any(|(i, _)| {
        l.get(i.saturating_add(3)..)
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    });
    epoch
        || el
        || fc
        || ["+deb", "ubuntu", "+dfsg", ".module+", "~deb"]
            .iter()
            .any(|m| l.contains(m))
}

/// The last part of a repository address, without `.git`.
fn repo_tail(url: &str) -> &str {
    let t = url.trim_end_matches('/');
    let t = t.strip_suffix(".git").unwrap_or(t);
    t.rsplit('/').next().unwrap_or_default()
}

/// One `affected[]` entry as kept: `[kind, names, default, readable,
/// items]`, None for a distribution entry.
/// An entry whose `platforms` name only systems that are not Linux
/// (Windows, macOS, iOS, iPadOS, Android, ChromeOS...): it says nothing about
/// this machine, neither "affected" nor "not affected" (kubectl's `cp` on
/// Windows once read as affected here). A list with anything else in it
/// ("Linux", "All platforms", a name not known) keeps the entry, as does a
/// missing, empty or unreadable list: only a clear "elsewhere" drops it.
fn other_systems_only(platforms: Option<&Value>) -> bool {
    let Some(Value::Array(list)) = platforms else {
        return false;
    };
    const OTHER: [&str; 13] = [
        "macos",
        "mac os",
        "mac os x",
        "osx",
        "os x",
        "ios",
        "ipados",
        "watchos",
        "tvos",
        "visionos",
        "android",
        "chromeos",
        "chrome os",
    ];
    !list.is_empty()
        && list.iter().all(|p| {
            p.as_str().is_some_and(|p| {
                let p = p.trim().to_lowercase();
                // "Windows Subsystem for Linux", "Windows and Linux": Linux.
                let linux = p.contains("linux") || p.contains("wsl");
                !linux
                    && (p == "windows" || p.starts_with("windows ") || OTHER.contains(&p.as_str()))
            })
        })
}

// Expand change points into adjacent intervals in the existing cache
// format. Only plain numeric SemVer endpoints have unambiguous ordering
// here. Reject the entire entry if a transition cannot be placed.
fn split_changes(v: &Map, start: &str, status: &str, items: &mut Vec<Value>) -> Option<()> {
    let points = v.get("changes")?.as_array()?;
    if items.len().saturating_add(points.len()) >= MAX_ITEMS {
        return None;
    }
    let plain = |s: &str| s.len() <= 60 && numeric(s) && s.split('.').count() == 3;
    if start != "0" && !plain(start) {
        return None;
    }
    let (upper, inclusive) = match (v.get("lessThan"), v.get("lessThanOrEqual")) {
        (Some(u), None) => (u.as_str()?, false),
        (None, Some(u)) => (u.as_str()?, true),
        _ => return None,
    };
    if upper != "*" && !plain(upper) {
        return None;
    }
    let mut changes = Vec::new();
    for change in points {
        let at = change.get("at")?.as_str()?;
        let next = change.get("status")?.as_str()?;
        if !plain(at) || !matches!(next, "affected" | "unaffected" | "unknown") {
            return None;
        }
        changes.push((at, next));
    }
    changes.sort_by(|a, b| crate::version::vercmp(a.0, b.0));
    let (mut lo, mut state) = (start, status);
    for (at, next) in changes {
        if !crate::version::vercmp(lo, at).is_lt() {
            return None;
        }
        items.push(Value::from(vec![
            state.into(),
            lo.into(),
            at.into(),
            Value::Null,
        ]));
        (lo, state) = (at, next);
    }
    if upper != "*" && !crate::version::vercmp(lo, upper).is_lt() {
        return None;
    }
    let (lt, le) = if inclusive {
        (Value::Null, upper.into())
    } else {
        (upper.into(), Value::Null)
    };
    items.push(Value::from(vec![state.into(), lo.into(), lt, le]));
    Some(())
}

fn reduce_entry(kind: &str, a: &Value) -> Option<Value> {
    let a = a.as_object()?;
    let vendor = fold(&field(a, "vendor", 120));
    if DISTRO_VENDORS.iter().any(|d| vendor.contains(d)) {
        return None;
    }
    if other_systems_only(a.get("platforms")) {
        return None;
    }
    let mut names = BTreeSet::new();
    for n in [
        field(a, "product", 120),
        field(a, "packageName", 120),
        repo_tail(&field(a, "collectionURL", 300)).to_string(),
        repo_tail(&field(a, "repo", 300)).to_string(),
    ] {
        let f = fold(&n);
        if !f.is_empty() && f.len() <= 80 {
            names.insert(f);
        }
    }
    if names.is_empty() {
        return None;
    }
    let default = a
        .get("defaultStatus")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "affected" | "unaffected"))
        .unwrap_or("unknown");
    let mut readable = true;
    let mut items = Vec::new();
    match a.get("versions") {
        None | Some(Value::Null) => {}
        Some(Value::Array(vs)) => {
            if vs.len() > MAX_ITEMS {
                readable = false;
            }
            for v in vs.iter().take(MAX_ITEMS) {
                let Some(v) = v.as_object() else {
                    readable = false;
                    continue;
                };
                let vtype = fold(&field(v, "versionType", 40));
                if DISTRO_TYPES.contains(&vtype.as_str()) {
                    return None;
                }
                let (Ok(ver), Ok(lt), Ok(le)) = (
                    opt_text(v, "version"),
                    opt_text(v, "lessThan"),
                    opt_text(v, "lessThanOrEqual"),
                ) else {
                    readable = false;
                    continue;
                };
                if [&ver, &lt, &le]
                    .iter()
                    .any(|x| x.as_deref().is_some_and(distro_version))
                {
                    return None;
                }
                let status = match v.get("status").and_then(Value::as_str) {
                    Some(s @ ("affected" | "unaffected" | "unknown")) => s,
                    _ => {
                        readable = false;
                        continue;
                    }
                };
                if items.len() >= MAX_ITEMS {
                    readable = false;
                    break;
                }
                if v.contains_key("changes") {
                    if vtype != "semver"
                        || ver
                            .as_deref()
                            .and_then(|lo| split_changes(v, lo, status, &mut items))
                            .is_none()
                    {
                        readable = false;
                    }
                    continue;
                }
                if !VERSION_TYPES.contains(&vtype.as_str()) {
                    readable = false;
                }
                let opt = |x: Option<String>| x.map_or(Value::Null, Value::from);
                items.push(Value::from(vec![status.into(), opt(ver), opt(lt), opt(le)]));
            }
        }
        Some(_) => readable = false,
    }
    Some(Value::from(vec![
        kind.into(),
        Value::Array(names.into_iter().map(Value::from).collect()),
        default.into(),
        readable.into(),
        Value::Array(items),
    ]))
}

/// A record from the API as kept in the copy.
pub fn reduce(record: &Value, id: &str, now_s: &str) -> Result<Map, SourceError> {
    let meta = record
        .get("cveMetadata")
        .and_then(Value::as_object)
        .ok_or_else(format_changed)?;
    if meta.get("cveId").and_then(Value::as_str) != Some(id) {
        return Err(format_changed());
    }
    let state = match meta.get("state").and_then(Value::as_str) {
        Some(s @ ("PUBLISHED" | "REJECTED")) => s,
        _ => return Err(format_changed()),
    };
    let mut out = Map::new();
    out.insert("at".into(), now_s.into());
    out.insert("state".into(), state.into());
    out.insert("updated".into(), field(meta, "dateUpdated", 40).into());
    let mut entries = Vec::new();
    let mut readable = true;
    if state == "PUBLISHED" {
        let cont = record
            .get("containers")
            .and_then(Value::as_object)
            .ok_or_else(format_changed)?;
        let mut blocks: Vec<(&str, &Value)> = Vec::new();
        if let Some(cna) = cont.get("cna") {
            blocks.push(("cna", cna));
        }
        if let Some(Value::Array(adp)) = cont.get("adp") {
            for b in adp {
                blocks.push(("adp", b));
            }
        }
        for (kind, b) in blocks {
            match b.get("affected") {
                None | Some(Value::Null) => {}
                Some(Value::Array(list)) => {
                    for a in list {
                        if let Some(e) = reduce_entry(kind, a) {
                            entries.push(e);
                        }
                    }
                }
                Some(_) => readable = false,
            }
        }
        if entries.len() > MAX_ENTRIES {
            entries.clear();
            readable = false;
        }
    }
    out.insert("readable".into(), readable.into());
    out.insert("entries".into(), Value::Array(entries));
    Ok(out)
}

// ------------------------------------------------------------------ judging

/// Digits and dots only, no empty part: a plain release number.
fn numeric(v: &str) -> bool {
    !v.is_empty()
        && v.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A lower or "less than" bound without trailing `.0` parts: `1.10.0` is
/// `1.10`, so an installed `1.10` is not below it and `2.0` is not below
/// `2.0.0`. Only plain release numbers, and never "through" bounds or named
/// versions (`=<10.6` says nothing of `10.6.0`): those `version::holds`
/// leaves open, which is the safe answer. A bound that loses its second
/// part loses its series too, so the series rule then answers "unknown".
fn trim0(v: &str) -> String {
    let mut s = v;
    if numeric(v) {
        while let Some(rest) = s.strip_suffix(".0") {
            if rest.is_empty() {
                break;
            }
            s = rest;
        }
    }
    s.to_string()
}

/// `A.B.*`: the upper end of a release series.
fn series_wildcard(b: &str) -> Option<(&str, &str)> {
    let stem = b.strip_suffix(".*")?;
    let (a, rest) = stem.split_once('.')?;
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit());
    (digits(a) && digits(rest)).then_some((a, rest))
}

/// One kept item: status, lower version, lessThan, lessThanOrEqual.
struct Item<'a> {
    status: &'a str,
    version: Option<&'a str>,
    lt: Option<&'a str>,
    le: Option<&'a str>,
}

impl Item<'_> {
    fn is_range(&self) -> bool {
        self.lt.is_some() || self.le.is_some()
    }

    /// The lower bound of a range: Ok(None) for "from the start", Err for
    /// a bound that is no version.
    fn lower(&self, trim: bool) -> Result<Option<String>, ()> {
        match self.version.map(str::trim) {
            None => Ok(None),
            Some(v) if NO_LOWER.contains(&v.to_ascii_lowercase().as_str()) => Ok(None),
            Some(v) if plausible_version(v) => {
                Ok(Some(if trim { trim0(v) } else { v.to_string() }))
            }
            Some(_) => Err(()),
        }
    }

    /// The upper bound, when it is a version.
    fn upper(&self) -> Option<String> {
        match (self.lt, self.le) {
            (Some(u), _) | (None, Some(u)) if u != "*" && plausible_version(u) => Some(trim0(u)),
            _ => None,
        }
    }

    /// The item in the tracker's constraint language, for `version::judge`
    /// (which knows bare upper bounds of several series and single named
    /// versions). None: it cannot be read.
    fn as_constraint(&self, backports: bool, trim: bool) -> Option<String> {
        if !self.is_range() {
            let v = self.version?.trim();
            // Not padded: a named version is that version, and "1.2" does
            // not say whether "1.2.0" is meant (version::holds says so).
            return plausible_version(v).then(|| format!("=={v}"));
        }
        enum Up {
            Open,
            Lt(String),
            Le(String),
        }
        let mut lower = self.lower(trim).ok()?;
        let up = match (self.lt, self.le) {
            (Some("*"), _) => Up::Open,
            (Some(u), _) if plausible_version(u) => {
                Up::Lt(if trim { trim0(u) } else { u.to_string() })
            }
            // "Through 10.6" is not "through 10.6.0": not padded.
            (None, Some(u)) if plausible_version(u) => Up::Le(u.to_string()),
            _ => return None,
        };
        if backports && !matches!(up, Up::Open) {
            lower = None;
        }
        Some(match (lower, up) {
            (None, Up::Open) => "*".into(),
            (None, Up::Lt(u)) => format!("<{u}"),
            (None, Up::Le(u)) => format!("=<{u}"),
            (Some(l), Up::Open) => format!("==>= {l}"),
            (Some(l), Up::Lt(u)) => format!("==>= {l}, < {u}"),
            (Some(l), Up::Le(u)) => format!("==>= {l}, <= {u}"),
        })
    }

    /// Does the item hold for `v`: Some(true), Some(false), or None when it
    /// cannot be told. Series wildcards in the upper bound
    /// are read here.
    fn holds(&self, v: &str) -> Option<bool> {
        // Bounds lose their trailing zeros only against a plain number: a
        // prerelease is compared with the bound as written.
        let trim = numeric(v);
        if !self.is_range() {
            let x = self.version?.trim();
            if !plausible_version(x) {
                return None;
            }
            return holds(v, Op::Eq, x);
        }
        let lower = self.lower(trim).ok()?;
        let low_ok = lower
            .as_deref()
            .is_none_or(|l| crate::version::vercmp(v, l) != Ordering::Less);
        let up_ok = match (self.lt, self.le) {
            (Some("*"), _) => Some(true),
            (Some(u), _) | (None, Some(u)) if series_wildcard(u).is_some() => {
                let own = crate::version::series(v);
                // The lower endpoint can be in an earlier series.
                let (major, minor) = own?;
                let upper = u.strip_suffix(".*")?;
                Some(!crate::version::vercmp(&format!("{major}.{minor}"), upper).is_gt())
            }
            (Some(u), _) if plausible_version(u) => Some(
                crate::version::vercmp(v, &if trim { trim0(u) } else { u.to_string() })
                    == Ordering::Less,
            ),
            (None, Some(u)) if plausible_version(u) => holds(v, Op::Le, u),
            _ => None,
        };
        match up_ok {
            Some(u) => Some(low_ok && u),
            None if !low_ok => Some(false),
            None => None,
        }
    }
}

/// One kept entry, read back.
struct Entry<'a> {
    cna: bool,
    names: Vec<&'a str>,
    default: &'a str,
    readable: bool,
    items: Vec<Item<'a>>,
}

fn text(x: &Value) -> Result<Option<&str>, SourceError> {
    match x {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.as_str())),
        _ => Err(damaged()),
    }
}

fn read_entry(e: &Value) -> Result<Entry<'_>, SourceError> {
    let [kind, names, default, readable, items] = e.as_array().ok_or_else(damaged)? else {
        return Err(damaged());
    };
    let names = names
        .as_array()
        .ok_or_else(damaged)?
        .iter()
        .map(|n| n.as_str().ok_or_else(damaged))
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::new();
    for it in items.as_array().ok_or_else(damaged)? {
        let [st, v, lt, le] = it.as_array().ok_or_else(damaged)? else {
            return Err(damaged());
        };
        out.push(Item {
            status: st.as_str().ok_or_else(damaged)?,
            version: text(v)?,
            lt: text(lt)?,
            le: text(le)?,
        });
    }
    Ok(Entry {
        cna: kind.as_str() == Some("cna"),
        names,
        default: default.as_str().ok_or_else(damaged)?,
        readable: readable.as_bool().ok_or_else(damaged)?,
        items: out,
    })
}

/// Ranges that overlap so that the upper bound of one lies inside another
/// (GNOME writes `1.48.1 <= v < 1.62.0`, `1.48.1 <= v < 1.60.3`,
/// `1.48.1 <= v < 1.58.5` for "fixed in 1.62.0, and in 1.60.3 and 1.58.5 of
/// the older series"). Read literally, 1.60.3 would be affected by the
/// first range. Such a list is read as bare upper bounds, one per series,
/// as `version::judge` reads them (and a version of no listed series
/// stays "unknown").
fn backport_list(affected: &[&Item]) -> bool {
    let ranges: Vec<(Option<String>, String)> = affected
        .iter()
        .filter_map(|i| Some((i.lower(true).ok()?, i.upper()?)))
        .collect();
    // Only ranges that all start at the same version, as GNOME writes them:
    // two ranges that merely overlap are two ranges.
    let first = ranges.first().and_then(|(l, _)| l.clone());
    first.is_some()
        && ranges.len() == affected.len()
        && ranges.iter().all(|(l, _)| *l == first)
        && ranges.iter().enumerate().any(|(a, (_, inner))| {
            ranges
                .iter()
                .enumerate()
                .any(|(b, (_, up))| a != b && crate::version::vercmp(inner, up) == Ordering::Less)
        })
}

/// The answer of one entry for an installed version, by the CVE record
/// format's rules: listed items first, then `defaultStatus`.
fn entry_verdict(e: &Entry, version: &str) -> Verdict {
    if !e.readable || !plausible_version(version) || crate::version::snapshot(version) {
        return Verdict::Unknown;
    }
    let v = version;
    let affected: Vec<&Item> = e.items.iter().filter(|i| i.status == "affected").collect();
    let unaffected: Vec<&Item> = e
        .items
        .iter()
        .filter(|i| i.status == "unaffected")
        .collect();
    if !affected.is_empty() {
        let backports = backport_list(&affected);
        let owned: Vec<Option<String>> = affected
            .iter()
            .map(|i| i.as_constraint(backports, numeric(v)))
            .collect();
        let cons: Vec<(&str, Option<&str>)> =
            owned.iter().map(|c| ("affected", c.as_deref())).collect();
        match judge(v, &cons) {
            Verdict::Affected => return Verdict::Affected,
            Verdict::Unknown => return Verdict::Unknown,
            Verdict::Unaffected => {}
        }
    }
    // No affected item holds. An item of status "unknown" that holds, or
    // may hold, leaves the answer open.
    if e.items
        .iter()
        .filter(|i| i.status == "unknown")
        .any(|i| i.holds(v) != Some(false))
    {
        return Verdict::Unknown;
    }
    let mut fixed = false;
    for i in &unaffected {
        match i.holds(v) {
            Some(true) => fixed = true,
            Some(false) => {}
            None => return Verdict::Unknown,
        }
    }
    if fixed {
        return Verdict::Unaffected;
    }
    match e.default {
        // Outside every affected range. Single named versions are examples,
        // so only ranges may lower.
        "unaffected" if !affected.is_empty() && affected.iter().all(|i| i.is_range()) => {
            Verdict::Unaffected
        }
        // Not in any listed fixed range: affected by default. Single named
        // fixed versions say nothing about the versions around them.
        "affected" if unaffected.iter().all(|i| i.is_range()) => Verdict::Affected,
        _ => Verdict::Unknown,
    }
}

/// The names an entry must carry to count as this package's own: the
/// package name, and for Python packages the name after the interpreter.
pub(crate) fn own_names(pname: &str) -> Vec<String> {
    let mut out = vec![fold(pname)];
    if pname.starts_with("python")
        && let Some((_, rest)) = pname.split_once('-')
    {
        out.push(fold(rest));
    }
    out.retain(|n| !n.is_empty() && !crate::matching::COMMON_WORDS.contains(&n.as_str()));
    out
}

/// What a kept record says about one installed version of `pname`: the
/// verdict and whether it may lower a verdict. None: the record has no
/// entry for this package (or is rejected, missing or unreadable).
///
/// `product_names` are the tracker's product names that belong to this
/// package (`matching::near_products`). Their entries count only when the
/// record has no entry with the package's own name, and they only raise.
pub fn judge_record(
    rec: &Map,
    version: &str,
    pname: &str,
    product_names: &[&str],
) -> Result<Option<(Verdict, bool)>, SourceError> {
    if rec.get("state").and_then(Value::as_str) != Some("PUBLISHED") {
        return Ok(None);
    }
    let readable = rec
        .get("readable")
        .and_then(Value::as_bool)
        .ok_or_else(damaged)?;
    let own = own_names(pname);
    let products: Vec<String> = product_names
        .iter()
        .map(|n| fold(n))
        .filter(|n| !n.is_empty() && !crate::matching::COMMON_WORDS.contains(&n.as_str()))
        .collect();
    let entries: Vec<Entry> = rec
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(damaged)?
        .iter()
        .map(read_entry)
        .collect::<Result<_, _>>()?;
    let is_own = |e: &Entry| e.names.iter().any(|n| own.iter().any(|o| o == n));
    let mut chosen: Vec<&Entry> = entries.iter().filter(|e| is_own(e)).collect();
    if chosen.is_empty() {
        chosen = entries
            .iter()
            .filter(|e| e.names.iter().any(|n| products.iter().any(|p| p == n)))
            .collect();
    }
    if chosen.is_empty() {
        return Ok(None);
    }
    let mut lowering = 0usize;
    let mut lowering_unaffected = 0usize;
    for e in chosen {
        let v = entry_verdict(e, version);
        if v == Verdict::Affected {
            return Ok(Some((Verdict::Affected, false)));
        }
        if is_own(e) && e.cna {
            lowering = lowering.saturating_add(1);
            if v == Verdict::Unaffected {
                lowering_unaffected = lowering_unaffected.saturating_add(1);
            }
        }
    }
    // Only a plain release number may be lowered. One with letters (a
    // prerelease, `2.0.0a1`, `1.1.1w`) or a packaging revision (`2.40-66`)
    // may sort either side of a bound: the record may raise it only.
    let plain = numeric(version);
    if readable && plain && lowering > 0 && lowering == lowering_unaffected {
        return Ok(Some((Verdict::Unaffected, true)));
    }
    Ok(Some((Verdict::Unknown, false)))
}

/// A tracker verdict with the record's answer: "affected" raises anything,
/// "not affected" replaces only "unknown". True when the record decided.
pub fn combine(tracker: Verdict, record: Option<(Verdict, bool)>) -> (Verdict, bool) {
    match (tracker, record) {
        (Verdict::Affected, _) => (Verdict::Affected, false),
        (_, Some((Verdict::Affected, _))) => (Verdict::Affected, true),
        (Verdict::Unknown, Some((Verdict::Unaffected, true))) => (Verdict::Unaffected, true),
        (t, _) => (t, false),
    }
}

// ------------------------------------------------------------------ the copy

/// The kept records by CVE id: an empty copy when there is none, an error
/// for a copy that cannot be read, is of another shape, or holds a record
/// that cannot be read (checked here, so that judging cannot fail later).
pub fn records_of(copy: &Map) -> Result<&Map, SourceError> {
    if copy.is_empty() {
        static EMPTY: std::sync::OnceLock<Map> = std::sync::OnceLock::new();
        return Ok(EMPTY.get_or_init(Map::new));
    }
    if copy.get("format").and_then(Value::as_i64) != Some(FORMAT) {
        return Err(damaged());
    }
    let records = copy
        .get("records")
        .and_then(Value::as_object)
        .ok_or_else(damaged)?;
    for (id, r) in records.iter() {
        let r = r.as_object().ok_or_else(damaged)?;
        let tried_bad = r
            .get("tried")
            .is_some_and(|t| t.as_str().and_then(parse_iso).is_none());
        if !is_cve_id(id)
            || tried_bad
            || r.get("at")
                .and_then(Value::as_str)
                .and_then(parse_iso)
                .is_none()
        {
            return Err(damaged());
        }
        match r.get("state").and_then(Value::as_str) {
            Some("PUBLISHED") => {
                r.get("readable")
                    .and_then(Value::as_bool)
                    .ok_or_else(damaged)?;
                for e in r
                    .get("entries")
                    .and_then(Value::as_array)
                    .ok_or_else(damaged)?
                {
                    read_entry(e)?;
                }
            }
            Some("REJECTED" | "MISSING" | "UNREADABLE") => {}
            _ => return Err(damaged()),
        }
    }
    Ok(records)
}

/// An empty copy that is to be rebuilt: what replaces a damaged one.
pub fn fresh_copy() -> Map {
    let mut copy = Map::new();
    copy.insert("format".into(), FORMAT.into());
    copy.insert("rebuild".into(), true.into());
    copy.insert("records".into(), Value::Object(Map::new()));
    copy
}

/// Is the copy still being rebuilt after it was found damaged: then the
/// tracker is not judged, or findings closed by a record would come back
/// until their record is fetched again.
pub fn rebuilding(copy: &Map) -> bool {
    copy.get("rebuild")
        .is_some_and(|v| v.as_bool() == Some(true))
}

/// How one run of [`sync`] went.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Synced {
    /// Records asked for in this run.
    pub asked: usize,
    /// Records kept after the run.
    pub kept: usize,
    /// Wanted records not fetched yet, or due again, left for later runs.
    pub left: usize,
}

/// What `sync` tells while it runs.
pub enum Progress<'a> {
    /// Before the first request: how many this run makes at most.
    Planned(usize),
    /// Before each request: how many were made, of how many planned.
    Asked { asked: usize, planned: usize },
    /// After every [`SAVE_EVERY`] requests: how many were made, of how
    /// many planned, and the copy as it would be if the run stopped here.
    Partial {
        asked: usize,
        planned: usize,
        copy: &'a Map,
    },
}

/// Several records by address at once, the answers in the same order.
pub type Batch<'a> = &'a mut dyn FnMut(&[String]) -> Vec<JsonAnswer>;

/// What `sync` needs from outside: one record by address, the pause
/// between requests, and where it tells how far it is. With `batch` the
/// records are fetched [`AT_ONCE`] at a time, and the answers are still
/// judged one by one in order: a stop drops the answers after it, as if
/// they had not been asked for.
pub struct Fetch<'a> {
    pub get: &'a mut dyn FnMut(&str) -> JsonAnswer,
    pub batch: Option<Batch<'a>>,
    pub pause: &'a mut dyn FnMut(),
    pub progress: &'a mut dyn FnMut(Progress<'_>),
}

/// When a record read at some time is due again: after [`REFRESH_DAYS`]
/// plus 0 to [`SPREAD_DAYS`] minus one days, by its id only (never by
/// anything installed).
fn refresh_after(id: &str, current_year: i64) -> i64 {
    let old = id
        .strip_prefix("CVE-")
        .and_then(|r| r.get(..4))
        .and_then(|y| y.parse::<i64>().ok())
        .is_some_and(|y| y <= current_year.saturating_sub(2));
    let days = if old { OLD_REFRESH_DAYS } else { REFRESH_DAYS };
    let h = id
        .bytes()
        .fold(0u64, |a, b| a.wrapping_mul(31).wrapping_add(u64::from(b)));
    let spread = u64::try_from(SPREAD_DAYS)
        .ok()
        .and_then(|d| h.checked_rem(d))
        .and_then(|x| i64::try_from(x).ok())
        .unwrap_or(0);
    days.saturating_add(spread).saturating_mul(DAY)
}

/// A kept record with an entry kept as unreadable (`reduce_entry`).
fn has_unreadable_entry(r: &Value) -> bool {
    r.get("entries")
        .and_then(Value::as_array)
        .is_some_and(|es| {
            es.iter()
                .any(|e| e.as_array().and_then(|a| a.get(3)) == Some(&Value::Bool(false)))
        })
}

/// The copy as `sync` leaves it: the shape, whether it is still being
/// rebuilt, the records the service failed on (asked for last next time)
/// and the records.
fn assemble(
    records: Map,
    rebuild: bool,
    retry: BTreeSet<String>,
    requeue: BTreeSet<String>,
) -> Map {
    let mut copy = Map::new();
    copy.insert("format".into(), FORMAT.into());
    if rebuild {
        copy.insert("rebuild".into(), true.into());
    }
    // Always written: its presence says the one-time list was made.
    copy.insert(
        "requeue".into(),
        Value::Array(requeue.into_iter().map(Value::from).collect()),
    );
    if !retry.is_empty() {
        copy.insert(
            "retry".into(),
            Value::Array(retry.into_iter().map(Value::from).collect()),
        );
    }
    copy.insert("records".into(), Value::Object(records));
    copy
}

fn marker(state: &str, now_s: &str) -> Map {
    let mut m = Map::new();
    m.insert("at".into(), now_s.into());
    m.insert("state".into(), state.into());
    m
}

/// Bring the copy up to date with `wanted`: ask for what is missing (by
/// id), then for what is oldest, and drop what is no longer wanted when
/// `prune` (only with a whole tracker copy: a partial one would drop
/// records that findings still depend on). A damaged copy starts over.
/// Everything missing or due is asked for, up to [`MAX_PER_RUN`]. One
/// record that cannot be read is kept as unreadable and the run goes on;
/// the service failing stops it.
/// Three unreadable answers in a row (records not unreadable before) stop
/// the run too: the service is then answering with something else. Every
/// answer is kept before a stop, so the next run starts past it; a record
/// the service failed on is asked for last next time (`retry`). A
/// published record is never replaced by an unreadable answer.
pub fn sync(
    copy: &mut Map,
    wanted: &BTreeSet<String>,
    prune: bool,
    now: Timestamp,
    fetch: &mut Fetch,
) -> (Synced, Option<SourceError>) {
    let mut done = Synced::default();
    let (mut records, rebuild) = match records_of(copy) {
        Ok(r) => (r.clone(), rebuilding(copy)),
        Err(_) => (Map::new(), true),
    };
    // Records the service failed on last time: asked for last, so one
    // record the service always fails on cannot hold up the others.
    let failed_before: BTreeSet<String> = copy
        .get("retry")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter(|id| wanted.contains(*id))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if prune {
        let keys: Vec<String> = records.iter().map(|(k, _)| k.to_string()).collect();
        for k in keys {
            if !wanted.contains(&k) {
                records.remove(&k);
            }
        }
    }
    let now_s = now.iso();
    let mut missing: Vec<&String> = wanted
        .iter()
        .filter(|id| !records.contains_key(id.as_str()) && !failed_before.contains(*id))
        .collect();
    missing.sort();
    // Due by the last time it was asked for: `at` when it was read, `tried`
    // when a published record could not be read again.
    let last_asked = |r: &Value| {
        ["at", "tried"]
            .iter()
            .filter_map(|k| r.get(k).and_then(Value::as_str).and_then(parse_iso))
            .map(|t| t.0)
            .max()
            .unwrap_or(i64::MIN)
    };
    // Asked for again once, first among the due ones: the records kept
    // with an entry that could not be read before this build read more
    // (`changes` in numeric semver ranges). A list in the copy, made the
    // first time a copy without one is synced, so a run that stops early
    // leaves the rest for the next run. The shape of the copy is the same,
    // so FORMAT stays: a new format would drop the good records too.
    let requeue: BTreeSet<String> = match copy.get("requeue") {
        Some(Value::Array(ids)) => ids
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => records
            .iter()
            .filter(|(_, r)| has_unreadable_entry(r))
            .map(|(id, _)| id.to_string())
            .collect(),
    };
    let mut due: Vec<(i64, &String)> = Vec::new();
    for id in wanted {
        if let Some(r) = records.get(id) {
            let at = last_asked(r);
            if failed_before.contains(id) {
                continue;
            }
            if requeue.contains(id) {
                due.push((i64::MIN, id));
            } else if now.0.saturating_sub(at) >= refresh_after(id, crate::time::civil_year(now)) {
                due.push((at, id));
            }
        }
    }
    due.sort();
    let todo: Vec<&String> = missing
        .into_iter()
        .chain(due.into_iter().map(|(_, id)| id))
        .chain(failed_before.iter())
        .collect();
    let limit = MAX_PER_RUN;
    let mut error = None;
    let mut failed_on: Option<String> = None;
    let mut unreadable_in_a_row = 0usize;
    let mut readable_seen = false;
    let planned = todo.len().min(limit);
    (fetch.progress)(Progress::Planned(planned));
    // The records the service failed on before that were not asked for in
    // the first `asked` requests, plus the one it failed on now.
    let retry_after = |asked: usize, failed_on: Option<String>| -> BTreeSet<String> {
        let asked_ids: BTreeSet<&str> = todo.iter().take(asked).map(|s| s.as_str()).collect();
        let mut retry: BTreeSet<String> = failed_before
            .iter()
            .filter(|id| !asked_ids.contains(id.as_str()))
            .cloned()
            .collect();
        retry.extend(failed_on);
        retry
    };
    // Rebuilt only against a whole tracker copy: against a partial one the
    // records it does not name yet are still missing.
    let still_rebuilding = |left: usize| rebuild && !(left == 0 && prune);
    // What is left of the list once the first `asked` records were asked
    // for. A record not wanted now stays on it while the copy keeps it (a
    // partial tracker copy prunes nothing), so it is asked for once it is
    // wanted again, only a record the copy dropped leaves it.
    let requeue_after = |asked: usize, kept: &Map| -> BTreeSet<String> {
        let asked_ids: BTreeSet<&str> = todo.iter().take(asked).map(|s| s.as_str()).collect();
        requeue
            .iter()
            .filter(|id| kept.contains_key(id.as_str()) && !asked_ids.contains(id.as_str()))
            .cloned()
            .collect()
    };
    // Answers fetched ahead by the batch fetcher, for the next records in
    // order. What is left here at a stop was never judged: those records
    // count as not asked for.
    let mut ahead: std::collections::VecDeque<JsonAnswer> = std::collections::VecDeque::new();
    for (n, id) in todo.iter().take(limit).enumerate() {
        if done.asked > 0 && done.asked.checked_rem(SAVE_EVERY) == Some(0) {
            // As if the run stopped here, without an error.
            let left = todo.len().saturating_sub(done.asked);
            let partial = assemble(
                records.clone(),
                still_rebuilding(left),
                retry_after(done.asked, None),
                requeue_after(done.asked, &records),
            );
            (fetch.progress)(Progress::Partial {
                asked: done.asked,
                planned,
                copy: &partial,
            });
        }
        (fetch.progress)(Progress::Asked {
            asked: done.asked,
            planned,
        });
        if done.asked > 0 {
            (fetch.pause)();
        }
        if ahead.is_empty()
            && let Some(batch) = fetch.batch.as_mut()
        {
            let urls: Vec<String> = todo
                .iter()
                .take(limit)
                .skip(n)
                .take(AT_ONCE)
                .map(|id| format!("{RECORD_URL}{id}"))
                .collect();
            let mut got = batch(&urls);
            got.truncate(urls.len());
            ahead = got.into();
        }
        done.asked = done.asked.saturating_add(1);
        let answer = ahead
            .pop_front()
            .unwrap_or_else(|| (fetch.get)(&format!("{RECORD_URL}{id}")));
        // A server error (5xx) on one record may be about that record.
        let server_error = matches!(answer, Ok((status, _)) if status >= 500);
        let kept = match answer {
            Ok((200, Some(v))) => {
                Ok(reduce(&v, id, &now_s).unwrap_or_else(|_| marker("UNREADABLE", &now_s)))
            }
            Ok((404, _)) => Ok(marker("MISSING", &now_s)),
            Ok((429, _)) => Err(SourceError(
                "the CVE record service asks to wait (429)".into(),
            )),
            // Refused or timed out as a whole: the service, not this record.
            Ok((status, _))
                if status >= 500 || status == 200 || matches!(status, 401 | 403 | 407 | 408) =>
            {
                Err(SourceError(format!(
                    "the CVE record service answered {status}"
                )))
            }
            // Any other answer is about this one record.
            Ok(_) => Ok(marker("UNREADABLE", &now_s)),
            // A body that is no JSON, or too large: this record only.
            Err(e) if e.0.starts_with("the response is") => Ok(marker("UNREADABLE", &now_s)),
            Err(e) => Err(e),
        };
        let had_published = records
            .get(id.as_str())
            .and_then(|r| r.get("state"))
            .and_then(Value::as_str)
            == Some("PUBLISHED");
        let m = match kept {
            // A published record does not disappear (a withdrawn one comes
            // back as REJECTED): a 404 over it is no answer about it.
            Ok(m) if had_published && m.get("state").and_then(Value::as_str) == Some("MISSING") => {
                marker("UNREADABLE", &now_s)
            }
            Ok(m) => m,
            // A server error again on the record it failed on last time,
            // while others were read: a problem of that record, not of the
            // service. A refusal, a wait (429) or no connection still stops.
            Err(_) if server_error && failed_before.contains(id.as_str()) && readable_seen => {
                marker("UNREADABLE", &now_s)
            }
            Err(e) => {
                error = Some(e);
                failed_on = Some(id.to_string());
                break;
            }
        };
        if m.get("state").and_then(Value::as_str) != Some("UNREADABLE") {
            unreadable_in_a_row = 0;
            readable_seen = true;
            records.insert(id.to_string(), Value::Object(m));
            continue;
        }
        // Unreadable. A record that was unreadable before says nothing new
        // about the service; any other one counts towards a stop.
        let before = records
            .get(id.as_str())
            .and_then(|r| r.get("state"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let tried_before = records
            .get(id.as_str())
            .is_some_and(|r| r.get("tried").is_some());
        match before.as_deref() {
            // A record read earlier is not given up for one that cannot be
            // read now: kept, and asked for again a week later.
            Some("PUBLISHED") => {
                if let Some(Value::Object(r)) = records.get_mut(id.as_str()) {
                    r.insert("tried".into(), now_s.as_str().into());
                }
            }
            _ => {
                records.insert(id.to_string(), Value::Object(m));
            }
        }
        // Unreadable last time too (a marker, or a published record that
        // got `tried`): nothing new about the service.
        let known_bad = before.as_deref() == Some("UNREADABLE") || tried_before;
        if !known_bad {
            unreadable_in_a_row = unreadable_in_a_row.saturating_add(1);
        }
        if unreadable_in_a_row >= MAX_UNREADABLE_IN_A_ROW {
            error = Some(SourceError(
                "the CVE record service answers with something other than records".into(),
            ));
            break;
        }
    }
    done.kept = records.len();
    done.left = todo.len().saturating_sub(done.asked);
    if failed_on.is_some() {
        done.left = done.left.saturating_add(1);
    }
    let retry = retry_after(done.asked, failed_on);
    let requeue = requeue_after(done.asked, &records);
    *copy = assemble(records, still_rebuilding(done.left), retry, requeue);
    (done, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    #[test]
    fn entries_for_other_systems_only_are_left_out() {
        let p = |text: &str| json::parse(text.as_bytes()).ok();
        let only = |text: &str| other_systems_only(p(text).as_ref());
        assert!(only(r#"["Windows"]"#));
        assert!(only(r#"["MacOS", "iOS", "Windows 11"]"#));
        assert!(!only(r#"["Linux", "MacOS"]"#), "Linux is one of them");
        assert!(!only(r#"["All platforms"]"#));
        assert!(!only(r#"["Windows", "BSD"]"#), "a system not known");
        assert!(!only(r#"["Windows Subsystem for Linux"]"#));
        assert!(!only(r#"["Windows and Linux"]"#));
        assert!(!only("[]") && !only(r#""Windows""#) && !other_systems_only(None));
        let entry = |platforms: &str| {
            p(&format!(
                r#"{{"product":"kubernetes","platforms":{platforms},"defaultStatus":"unaffected",
                "versions":[{{"status":"affected","version":"1.36.0","lessThanOrEqual":"1.36.4"}}]}}"#
            ))
        };
        assert!(entry(r#"["Windows"]"#).is_some_and(|e| reduce_entry("cna", &e).is_none()));
        assert!(entry(r#"["Linux"]"#).is_some_and(|e| reduce_entry("cna", &e).is_some()));
    }

    #[test]
    fn old_records_are_asked_for_less_often() {
        let days = |id: &str| refresh_after(id, 2026) / DAY;
        for id in ["CVE-2026-1", "CVE-2025-31337", "CVE-2026-0042"] {
            assert!(
                (REFRESH_DAYS..REFRESH_DAYS + SPREAD_DAYS).contains(&days(id)),
                "{id}"
            );
        }
        for id in ["CVE-2024-1", "CVE-1999-0001", "CVE-2014-0160"] {
            assert!(
                (OLD_REFRESH_DAYS..OLD_REFRESH_DAYS + SPREAD_DAYS).contains(&days(id)),
                "{id}"
            );
        }
        // Not a CVE id: the usual round.
        assert!(days("GHSA-x") < OLD_REFRESH_DAYS);
    }

    fn rec(affected: &str) -> Map {
        let text = format!(
            r#"{{"cveMetadata":{{"cveId":"CVE-2026-1","state":"PUBLISHED","dateUpdated":"2026-11-07T00:00:00Z"}},"containers":{{"cna":{{"affected":{affected}}}}}}}"#
        );
        let v = json::parse(text.as_bytes()).unwrap_or(Value::Null);
        reduce(&v, "CVE-2026-1", "2026-11-15T00:00:00Z").unwrap_or_default()
    }

    fn j(r: &Map, v: &str, pname: &str) -> Option<(Verdict, bool)> {
        judge_record(r, v, pname, &[]).ok().flatten()
    }

    const GNOME: &str = r#"[{"vendor":"GNOME","product":"gvfs","packageName":"gvfs","collectionURL":"https://gitlab.gnome.org/GNOME/gvfs","defaultStatus":"unaffected","versions":[{"status":"affected","version":"1.10.0","lessThan":"1.60.2","versionType":"semver"}]},
        {"vendor":"Red Hat","product":"Red Hat Enterprise Linux 10","packageName":"gvfs","defaultStatus":"affected","versions":[{"status":"unaffected","version":"0:1.54.4-3.el10_1","lessThan":"*","versionType":"rpm"}]}]"#;

    #[test]
    fn upstream_entry_decides_distribution_entry_is_dropped() {
        let r = rec(GNOME);
        assert_eq!(j(&r, "1.60.3", "gvfs"), Some((Verdict::Unaffected, true)));
        assert_eq!(j(&r, "1.60.1", "gvfs"), Some((Verdict::Affected, false)));
        assert_eq!(
            j(&r, "1.10", "gvfs"),
            Some((Verdict::Affected, false)),
            "1.10 is 1.10.0"
        );
        assert_eq!(j(&r, "1.9.9", "gvfs"), Some((Verdict::Unaffected, true)));
        // Only the Red Hat entry: nothing to say.
        let rh = rec(
            r#"[{"vendor":"Red Hat","product":"Red Hat Enterprise Linux 10","packageName":"libsoup3","defaultStatus":"affected","versions":[{"status":"unaffected","version":"0:3.6.5-3.el10_2.20","lessThan":"*","versionType":"rpm"}]}]"#,
        );
        assert_eq!(j(&rh, "3.6.5", "libsoup3"), None);
        // CISA writes the vendor folded.
        let rh2 = rec(r#"[{"vendor":"redhat","product":"libsoup3","defaultStatus":"affected"}]"#);
        assert_eq!(j(&rh2, "3.6.5", "libsoup3"), None);
    }

    #[test]
    fn unknown_stays_unknown() {
        // Single named versions are examples.
        let r = rec(
            r#"[{"vendor":"Artifex","product":"MuPDF","defaultStatus":"unaffected","versions":[{"status":"affected","version":"1.28.2"},{"status":"affected","version":"1.28.4"}]}]"#,
        );
        assert_eq!(j(&r, "1.27.2", "mupdf"), Some((Verdict::Unknown, false)));
        assert_eq!(j(&r, "1.28.4", "mupdf"), Some((Verdict::Affected, false)));
        // No defaultStatus: outside the range is not "not affected".
        let r = rec(
            r#"[{"vendor":"x","product":"foo","versions":[{"status":"affected","version":"0","lessThan":"2.0"}]}]"#,
        );
        assert_eq!(j(&r, "2.1", "foo"), Some((Verdict::Unknown, false)));
        assert_eq!(j(&r, "1.5", "foo"), Some((Verdict::Affected, false)));
        // Git hashes are no versions.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"1da177e4c3f4","lessThan":"5903987091bb","versionType":"git"}]}]"#,
        );
        assert_eq!(j(&r, "1.2", "foo"), Some((Verdict::Unknown, false)));
        // An item of status "unknown" that holds.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"1.0","lessThan":"1.5"},{"status":"unknown","version":"2.0","lessThan":"3.0"}]}]"#,
        );
        assert_eq!(j(&r, "2.5", "foo"), Some((Verdict::Unknown, false)));
        assert_eq!(j(&r, "3.5", "foo"), Some((Verdict::Unaffected, true)));
        // Several bare upper bounds: the version's own series decides, and
        // without one the answer is open (the OpenSSL shape).
        let r = rec(
            r#"[{"vendor":"OpenSSL","product":"OpenSSL","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"3.0.24"},{"status":"affected","version":"0","lessThan":"3.5.10"},{"status":"affected","version":"0","lessThan":"4.0.4"}]}]"#,
        );
        assert_eq!(
            j(&r, "3.5.10", "openssl"),
            Some((Verdict::Unaffected, true))
        );
        assert_eq!(j(&r, "3.5.9", "openssl"), Some((Verdict::Affected, false)));
        assert_eq!(j(&r, "1.1.1w", "openssl"), Some((Verdict::Unknown, false)));
        // A wildcard in an affected range cannot be read.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"5.10","lessThanOrEqual":"5.10.*"}]}]"#,
        );
        assert_eq!(j(&r, "5.10.3", "foo"), Some((Verdict::Unknown, false)));
        // "Through X" against X with a tail.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThanOrEqual":"10.6"}]}]"#,
        );
        assert_eq!(j(&r, "10.6p1", "foo"), Some((Verdict::Unknown, false)));
    }

    #[test]
    fn backports_written_as_overlapping_ranges() {
        let r = rec(
            r#"[{"vendor":"GNOME","product":"gvfs","defaultStatus":"unaffected","versions":[{"status":"affected","version":"1.48.1","lessThan":"1.62.0"},{"status":"affected","version":"1.48.1","lessThan":"1.60.3"},{"status":"affected","version":"1.48.1","lessThan":"1.58.5"}]}]"#,
        );
        assert_eq!(
            j(&r, "1.60.3", "gvfs"),
            Some((Verdict::Unaffected, true)),
            "fixed in its series"
        );
        assert_eq!(j(&r, "1.60.2", "gvfs"), Some((Verdict::Affected, false)));
        assert_eq!(j(&r, "1.62.0", "gvfs"), Some((Verdict::Unaffected, true)));
        assert_eq!(
            j(&r, "1.61.1", "gvfs"),
            Some((Verdict::Unknown, false)),
            "a series the record does not name"
        );
        // Ranges that do not overlap keep their lower bounds.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"2.0","lessThan":"2.3.6"},{"status":"affected","version":"3.0","lessThan":"3.1.2"}]}]"#,
        );
        assert_eq!(j(&r, "2.5", "foo"), Some((Verdict::Unaffected, true)));
        assert_eq!(j(&r, "1.9", "foo"), Some((Verdict::Unaffected, true)));
        assert_eq!(j(&r, "3.1.0", "foo"), Some((Verdict::Affected, false)));
    }

    #[test]
    fn changes_in_numeric_semver_ranges() {
        let r = rec(
            r#"[{"product":"foo","defaultStatus":"unaffected","versions":[
            {"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected",
             "changes":[{"at":"1.10.0","status":"affected"},{"at":"1.3.0","status":"unaffected"}]}]}]"#,
        );
        assert_eq!(j(&r, "1.2.0", "foo"), Some((Verdict::Affected, false)));
        assert_eq!(j(&r, "1.3.0", "foo"), Some((Verdict::Unaffected, true)));
        assert_eq!(j(&r, "1.10.0", "foo"), Some((Verdict::Affected, false)));
        assert_eq!(j(&r, "2.0.0", "foo"), Some((Verdict::Unaffected, true)));
        let bad = rec(r#"[{"product":"foo","defaultStatus":"affected","versions":[
            {"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected",
             "changes":[{"at":"1.3.0","status":"unaffected"},{"at":"1.3.0","status":"affected"}]}]}]"#);
        assert_eq!(j(&bad, "1.4.0", "foo"), Some((Verdict::Unknown, false)));
    }

    #[test]
    fn fixed_from_and_series() {
        let cross = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"affected","versions":[{"version":"1.0.0","status":"unaffected","versionType":"semver","lessThan":"1.4.*"}]}]"#,
        );
        assert_eq!(j(&cross, "0.9.0", "foo"), Some((Verdict::Affected, false)));
        assert_eq!(j(&cross, "1.2.0", "foo"), Some((Verdict::Unaffected, true)));
        assert_eq!(j(&cross, "1.4.8", "foo"), Some((Verdict::Unaffected, true)));
        assert_eq!(j(&cross, "1.5.0", "foo"), Some((Verdict::Affected, false)));
        // Jenkins style: affected by default, fixed from a version, and in
        // one older series from another.
        let r = rec(
            r#"[{"vendor":"Jenkins Project","product":"Jenkins","defaultStatus":"affected","versions":[{"version":"2.580","versionType":"maven","lessThan":"*","status":"unaffected"},{"version":"2.568.3","versionType":"maven","lessThan":"2.568.*","status":"unaffected"}]}]"#,
        );
        assert_eq!(j(&r, "2.581", "jenkins"), Some((Verdict::Unaffected, true)));
        assert_eq!(
            j(&r, "2.568.4", "jenkins"),
            Some((Verdict::Unaffected, true))
        );
        assert_eq!(
            j(&r, "2.568.1", "jenkins"),
            Some((Verdict::Affected, false))
        );
        assert_eq!(
            j(&r, "2.560.1", "jenkins"),
            Some((Verdict::Affected, false))
        );
        // Fixed named as single versions: says nothing about others.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"affected","versions":[{"status":"unaffected","version":"2.0"}]}]"#,
        );
        assert_eq!(j(&r, "1.0", "foo"), Some((Verdict::Unknown, false)));
        assert_eq!(j(&r, "2.0", "foo"), Some((Verdict::Unaffected, true)));
        // All versions affected, nothing fixed.
        let r = rec(
            r#"[{"vendor":"GNOME","product":"GIMP","packageName":"gimp","defaultStatus":"affected"}]"#,
        );
        assert_eq!(j(&r, "3.0.4", "gimp"), Some((Verdict::Affected, false)));
    }

    #[test]
    fn who_may_lower() {
        // An entry that matches only the tracker's product name raises only.
        let r = rec(
            r#"[{"vendor":"x","product":"containerd","defaultStatus":"unaffected","versions":[{"status":"affected","version":"2.3.0","lessThan":"2.3.6"}]}]"#,
        );
        assert_eq!(
            judge_record(&r, "27.5.1", "docker", &["containerd"])
                .ok()
                .flatten(),
            Some((Verdict::Unknown, false))
        );
        assert_eq!(
            j(&r, "2.3.7", "containerd"),
            Some((Verdict::Unaffected, true))
        );
        // Python packages are named after the interpreter.
        let r = rec(
            r#"[{"vendor":"authlib","product":"authlib","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"1.7.3"}]}]"#,
        );
        assert_eq!(
            j(&r, "1.7.3", "python3.13-authlib"),
            Some((Verdict::Unaffected, true))
        );
        // A third party's entry raises only.
        let text = r#"{"cveMetadata":{"cveId":"CVE-2026-1","state":"PUBLISHED"},"containers":{"cna":{"affected":[]},"adp":[{"affected":[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"2.0"}]}]}]}}"#;
        let r = reduce(
            &json::parse(text.as_bytes()).unwrap_or(Value::Null),
            "CVE-2026-1",
            "x",
        )
        .unwrap_or_default();
        assert_eq!(j(&r, "2.1", "foo"), Some((Verdict::Unknown, false)));
        assert_eq!(j(&r, "1.1", "foo"), Some((Verdict::Affected, false)));
        // Two own entries that disagree.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"2.0"}]},{"vendor":"y","product":"foo","versions":[{"status":"affected","version":"0","lessThan":"2.0"}]}]"#,
        );
        assert_eq!(j(&r, "2.1", "foo"), Some((Verdict::Unknown, false)));
    }

    #[test]
    fn prereleases_and_widths() {
        // A prerelease is not the release: before 2.0.0, so inside "< 2.0.0".
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"2.0.0"}]}]"#,
        );
        assert_eq!(j(&r, "2.0.0-rc1", "foo"), Some((Verdict::Affected, false)));
        assert_eq!(
            j(&r, "2.0", "foo"),
            Some((Verdict::Unaffected, true)),
            "2.0 is 2.0.0"
        );
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"affected","versions":[{"status":"unaffected","version":"10.0","lessThan":"*"}]}]"#,
        );
        assert_eq!(
            j(&r, "10.0-rc5", "foo"),
            Some((Verdict::Affected, false)),
            "not fixed yet"
        );
        // The series of 4.0.0 is 4.0.
        let r = rec(
            r#"[{"vendor":"OpenSSL","product":"openssl","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"3.0.24"},{"status":"affected","version":"0","lessThan":"3.5.10"},{"status":"affected","version":"0","lessThan":"4.0.4"}]}]"#,
        );
        assert_eq!(j(&r, "4.0.0", "openssl"), Some((Verdict::Affected, false)));
    }

    #[test]
    fn letters_and_through_bounds_never_lower() {
        let lt = |b: &str| {
            rec(&format!(
                r#"[{{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{{"status":"affected","version":"0","lessThan":"{b}"}}]}}]"#
            ))
        };
        assert_eq!(
            j(&lt("2.0"), "2.0.0-rc1", "foo"),
            Some((Verdict::Unknown, false))
        );
        assert_eq!(
            j(&lt("2.0.0"), "2.0.0a1", "foo"),
            Some((Verdict::Unknown, false)),
            "PEP 440 prerelease"
        );
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThanOrEqual":"10.6"}]}]"#,
        );
        assert_eq!(
            j(&r, "10.6.1", "foo"),
            Some((Verdict::Unknown, false)),
            "through 10.6 says nothing of 10.6.1"
        );
        assert_eq!(j(&r, "10.7", "foo"), Some((Verdict::Unaffected, true)));
        // Two ranges that only overlap are not a backport list.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"1.0","lessThan":"1.5"},{"status":"affected","version":"1.2","lessThan":"2.0"}]}]"#,
        );
        assert_eq!(j(&r, "1.5.3", "foo"), Some((Verdict::Affected, false)));
    }

    #[test]
    fn widths_without_padding() {
        // A one-part bound has no series: the series rule answers "unknown".
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"3"},{"status":"affected","version":"0","lessThan":"3.11.4"}]}]"#,
        );
        assert_eq!(j(&r, "3.0.1", "foo"), Some((Verdict::Unknown, false)));
        // An installed 10.6 is through 10.6.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"10.0.0","lessThanOrEqual":"10.6"}]}]"#,
        );
        assert_eq!(j(&r, "10.6", "foo"), Some((Verdict::Affected, false)));
        // A packaging revision is not a patch number.
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"2.40.1"}]}]"#,
        );
        assert_eq!(j(&r, "2.40-66", "foo"), Some((Verdict::Unknown, false)));
    }

    #[test]
    fn unreadable_answers_before_a_stop_are_asked_again() {
        let wanted: BTreeSet<String> = [
            "CVE-2026-0001",
            "CVE-2026-0002",
            "CVE-2026-0003",
            "CVE-2026-0004",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut page = |_: &str| -> JsonAnswer {
            Err(SourceError("the response is not valid JSON: x".into()))
        };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut page,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let mut copy = Map::new();
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(
            err.is_some() && done.asked == 3 && done.left == 1,
            "{done:?}"
        );
        // Three records that really cannot be read: the next run does not
        // stop on them again, it goes on to the fourth.
        let asked = std::cell::RefCell::new(Vec::<String>::new());
        let mut three_bad = |url: &str| -> JsonAnswer {
            let id = url.rsplit('/').next().unwrap_or_default().to_string();
            asked.borrow_mut().push(id.clone());
            if id == "CVE-2026-0004" {
                let text = format!(
                    r#"{{"cveMetadata":{{"cveId":"{id}","state":"PUBLISHED"}},"containers":{{"cna":{{}}}}}}"#
                );
                return Ok((200, json::parse(text.as_bytes()).ok()));
            }
            Err(SourceError("the response is not valid JSON: x".into()))
        };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut three_bad,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(err.is_none() && done.left == 0, "{done:?} {err:?}");
        assert_eq!(
            *asked.borrow(),
            ["CVE-2026-0004"],
            "the unreadable ones are not due for a week"
        );
        assert_eq!(records_of(&copy).map(Map::len).unwrap_or(0), 4);
        // A week later they are due together, and still do not stop the run.
        let mut f = Fetch {
            get: &mut three_bad,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let week = Timestamp(REFRESH_DAYS.saturating_add(SPREAD_DAYS).saturating_mul(DAY));
        let (done, err) = sync(&mut copy, &wanted, true, week, &mut f);
        assert!(err.is_none() && done.asked == 4, "{done:?} {err:?}");
    }

    #[test]
    fn records_that_stop_a_run_do_not_stop_the_next() {
        let wanted: BTreeSet<String> = (1..=5).map(|n| format!("CVE-2026-000{n}")).collect();
        let ok = |id: &str| -> JsonAnswer {
            let text = format!(
                r#"{{"cveMetadata":{{"cveId":"{id}","state":"PUBLISHED"}},"containers":{{"cna":{{}}}}}}"#
            );
            Ok((200, json::parse(text.as_bytes()).ok()))
        };
        let mut copy = Map::new();
        let mut all_ok = |url: &str| ok(url.rsplit('/').next().unwrap_or_default());
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut all_ok,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let _ = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        // A week later the first three changed shape: the run stops on them,
        // they stay published, and the next run goes on with the others.
        let asked = std::cell::RefCell::new(Vec::<String>::new());
        let mut changed = |url: &str| -> JsonAnswer {
            let id = url.rsplit('/').next().unwrap_or_default().to_string();
            asked.borrow_mut().push(id.clone());
            if id.as_str() <= "CVE-2026-0003" {
                return Ok((200, json::parse(br#"{"cveMetadata":{}}"#).ok()));
            }
            ok(&id)
        };
        let mut pause = || {};
        let week = Timestamp(REFRESH_DAYS.saturating_add(SPREAD_DAYS).saturating_mul(DAY));
        let mut f = Fetch {
            get: &mut changed,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let (done, err) = sync(&mut copy, &wanted, true, week, &mut f);
        assert!(err.is_some() && done.asked == 3, "{done:?}");
        let (_, err) = sync(
            &mut copy,
            &wanted,
            true,
            Timestamp(week.0.saturating_add(DAY)),
            &mut f,
        );
        assert!(err.is_none());
        assert_eq!(
            asked.borrow().get(3..).map(<[String]>::to_vec),
            Some(vec![
                "CVE-2026-0004".to_string(),
                "CVE-2026-0005".to_string()
            ])
        );
        let recs = records_of(&copy).cloned().unwrap_or_default();
        assert!(
            recs.values()
                .all(|r| r.get("state").and_then(Value::as_str) == Some("PUBLISHED"))
        );
        // A record the service always fails on is asked for last.
        let mut copy = Map::new();
        let asked = std::cell::RefCell::new(Vec::<String>::new());
        let mut one_fails = |url: &str| -> JsonAnswer {
            let id = url.rsplit('/').next().unwrap_or_default().to_string();
            asked.borrow_mut().push(id.clone());
            if id == "CVE-2026-0001" {
                return Ok((503, None));
            }
            ok(&id)
        };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut one_fails,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(
            err.is_some() && done.asked == 1 && done.left == 5,
            "{done:?}"
        );
        // Asked for last next time, failing again while the others were
        // read: kept as unreadable, the source is fine and nothing is left.
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(
            err.is_none() && done.kept == 5 && done.left == 0,
            "{done:?} {:?}",
            asked.borrow()
        );
        assert!(copy.get("retry").is_none());
        // A wait (429) on the retried record, after a readable answer, still
        // stops the run and keeps it for later; a 5xx there does not.
        for (status, stops) in [(429u16, true), (503, false)] {
            let mut answer = |url: &str| -> JsonAnswer {
                if url.ends_with("CVE-2026-0002") {
                    return Ok((status, None));
                }
                ok(url.rsplit('/').next().unwrap_or_default())
            };
            let mut retry_copy = Map::new();
            retry_copy.insert("format".into(), FORMAT.into());
            retry_copy.insert(
                "retry".into(),
                Value::from(vec![Value::from("CVE-2026-0002")]),
            );
            retry_copy.insert("records".into(), Value::Object(Map::new()));
            let two: BTreeSet<String> = ["CVE-2026-0001", "CVE-2026-0002"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let mut pause2 = || {};
            let mut f2 = Fetch {
                get: &mut answer,
                batch: None,
                pause: &mut pause2,
                progress: &mut |_| {},
            };
            let (done, err) = sync(&mut retry_copy, &two, true, Timestamp(0), &mut f2);
            assert_eq!(err.is_some(), stops, "{status} {done:?}");
            assert_eq!(retry_copy.get("retry").is_some(), stops, "{status}");
        }
        // A 404 over a published record is no answer about it.
        let mut gone = |_: &str| -> JsonAnswer { Ok((404, None)) };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut gone,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let week = Timestamp(REFRESH_DAYS.saturating_add(SPREAD_DAYS).saturating_mul(DAY));
        let (done, err) = sync(&mut copy, &wanted, true, week, &mut f);
        assert!(err.is_some() && done.asked == 4, "{done:?}");
        let recs = records_of(&copy).cloned().unwrap_or_default();
        let published = recs
            .values()
            .filter(|r| r.get("state").and_then(Value::as_str) == Some("PUBLISHED"))
            .count();
        assert_eq!(published, 4, "{recs:?}");
    }

    #[test]
    fn a_service_that_refuses_stops_the_run() {
        let wanted: BTreeSet<String> = [
            "CVE-2026-0001",
            "CVE-2026-0002",
            "CVE-2026-0003",
            "CVE-2026-0004",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut pause = || {};
        // 403 for everything: the service, not a record.
        let mut get403 = |_: &str| -> JsonAnswer { Ok((403, None)) };
        let mut f = Fetch {
            get: &mut get403,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let mut copy = Map::new();
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(
            err.is_some() && done.asked == 1 && records_of(&copy).map(Map::len).unwrap_or(9) == 0
        );
        // A maintenance page with status 200: three in a row stop it.
        let mut page = |_: &str| -> JsonAnswer {
            Err(SourceError("the response is not valid JSON: x".into()))
        };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut page,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(err.is_some() && done.asked == 3, "{done:?}");
        // A record read earlier stays when it cannot be read now.
        let mut good = |url: &str| -> JsonAnswer {
            let id = url.rsplit('/').next().unwrap_or_default();
            let text = format!(
                r#"{{"cveMetadata":{{"cveId":"{id}","state":"PUBLISHED"}},"containers":{{"cna":{{}}}}}}"#
            );
            Ok((200, json::parse(text.as_bytes()).ok()))
        };
        let mut pause = || {};
        let mut copy = Map::new();
        let mut f = Fetch {
            get: &mut good,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let _ = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        let mut page = |_: &str| -> JsonAnswer {
            Err(SourceError("the response is not valid JSON: x".into()))
        };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut page,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let later = Timestamp(REFRESH_DAYS.saturating_add(SPREAD_DAYS).saturating_mul(DAY));
        let _ = sync(&mut copy, &wanted, true, later, &mut f);
        let recs = records_of(&copy).cloned().unwrap_or_default();
        assert!(
            recs.values()
                .all(|r| r.get("state").and_then(Value::as_str) == Some("PUBLISHED"))
        );
    }

    #[test]
    fn product_entries_only_without_an_own_one() {
        let r = rec(
            r#"[{"vendor":"x","product":"foo","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"2.1"}]},{"vendor":"x","product":"foo-plugin","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"5.0"}]}]"#,
        );
        assert_eq!(
            judge_record(&r, "3.0", "foo", &["foo", "foo-plugin"])
                .ok()
                .flatten(),
            Some((Verdict::Unaffected, true))
        );
    }

    #[test]
    fn damaged_records_are_found_when_read() {
        let good = rec(GNOME);
        let mut records = Map::new();
        records.insert("CVE-2026-0001".into(), Value::Object(good));
        let mut copy = Map::new();
        copy.insert("format".into(), FORMAT.into());
        copy.insert("records".into(), Value::Object(records.clone()));
        assert!(records_of(&copy).is_ok());
        let mut bad = Map::new();
        bad.insert("at".into(), "2026-11-15T00:00:00Z".into());
        bad.insert("state".into(), "PUBLISHED".into());
        bad.insert("readable".into(), true.into());
        bad.insert("entries".into(), Value::from(vec![Value::from("x")]));
        records.insert("CVE-2026-0002".into(), Value::Object(bad));
        copy.insert("records".into(), Value::Object(records));
        assert!(
            records_of(&copy).is_err(),
            "an entry that cannot be read damages the copy"
        );
    }

    #[test]
    fn one_bad_record_does_not_stop_the_rest() {
        let wanted: BTreeSet<String> = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut get = |url: &str| -> JsonAnswer {
            let id = url.rsplit('/').next().unwrap_or_default();
            if id == "CVE-2026-0001" {
                return Err(SourceError("the response is not valid JSON: x".into()));
            }
            if id == "CVE-2026-0002" {
                let text = r#"{"cveMetadata":{"cveId":"CVE-2099-0001","state":"PUBLISHED"}}"#;
                return Ok((200, json::parse(text.as_bytes()).ok()));
            }
            let text = format!(
                r#"{{"cveMetadata":{{"cveId":"{id}","state":"PUBLISHED"}},"containers":{{"cna":{{}}}}}}"#
            );
            Ok((200, json::parse(text.as_bytes()).ok()))
        };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut get,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let mut copy = Map::new();
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(
            err.is_none() && done.asked == 3 && done.left == 0,
            "{done:?} {err:?}"
        );
        let recs = records_of(&copy).cloned().unwrap_or_default();
        let state = |id: &str| {
            recs.get(id)
                .and_then(|r| r.get("state"))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        assert_eq!(state("CVE-2026-0001").as_deref(), Some("UNREADABLE"));
        assert_eq!(state("CVE-2026-0002").as_deref(), Some("UNREADABLE"));
        assert_eq!(state("CVE-2026-0003").as_deref(), Some("PUBLISHED"));
        // A partial tracker copy drops nothing.
        let fewer: BTreeSet<String> = ["CVE-2026-0003".to_string()].into_iter().collect();
        let (_, _) = sync(&mut copy, &fewer, false, Timestamp(0), &mut f);
        assert_eq!(records_of(&copy).map(Map::len).unwrap_or(0), 3);
        let (_, _) = sync(&mut copy, &fewer, true, Timestamp(0), &mut f);
        assert_eq!(records_of(&copy).map(Map::len).unwrap_or(0), 1);
    }

    #[test]
    fn combining() {
        use Verdict::*;
        assert_eq!(
            combine(Unknown, Some((Unaffected, true))),
            (Unaffected, true)
        );
        assert_eq!(
            combine(Unknown, Some((Unaffected, false))),
            (Unknown, false)
        );
        assert_eq!(
            combine(Affected, Some((Unaffected, true))),
            (Affected, false)
        );
        assert_eq!(
            combine(Unaffected, Some((Affected, false))),
            (Affected, true)
        );
        assert_eq!(combine(Unknown, None), (Unknown, false));
    }

    #[test]
    fn wanted_ignores_the_inventory() {
        let text = r#"{"A":{"sug":[{"cve":"CVE-2026-0001","ap":[["foo",[]]]},{"cve":"CVE-2026-0002","ap":[["foo",[["affected","<2.0"]]]]},{"cve":"CVE-2026-0003","ap":[["foo",[["affected","==1.2"]]]]},{"cve":"CVE-2026-0004","ap":[["foo",[["affected","=<edk2-stable2026"]]]]},{"cve":"CVE-2026-0005","ap":[["foo",[["affected","<2.0"],["affected",null]]]]},{"cve":"CVE-2026-0006","ap":[["foo",[["affected","<2.0"],["unaffected",null]]]]},{"cve":"CVE-2026-0007","ap":[["foo",[["affected","<2.0"],["unknown",">=2.0"]]]]},{"cve":"x; rm","ap":[]}]}}"#;
        let v = json::parse(text.as_bytes()).unwrap_or(Value::Null);
        let w = wanted(v.as_object().unwrap_or(&Map::new()));
        let got: Vec<&str> = w.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            [
                "CVE-2026-0001",
                "CVE-2026-0003",
                "CVE-2026-0004",
                "CVE-2026-0005",
                "CVE-2026-0007"
            ]
        );
    }

    #[test]
    fn sync_keeps_progress_and_order() {
        let wanted: BTreeSet<String> = ["CVE-2026-0003", "CVE-2026-0001", "CVE-2026-0002"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut copy = Map::new();
        let mut asked: Vec<String> = Vec::new();
        let mut get = |url: &str| -> JsonAnswer {
            asked.push(url.to_string());
            if url.ends_with("CVE-2026-0002") {
                return Ok((503, None));
            }
            let id = url.rsplit('/').next().unwrap_or_default();
            let text = format!(
                r#"{{"cveMetadata":{{"cveId":"{id}","state":"PUBLISHED"}},"containers":{{"cna":{{}}}}}}"#
            );
            Ok((200, json::parse(text.as_bytes()).ok()))
        };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut get,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(err.is_some());
        assert_eq!(done.asked, 2);
        assert_eq!(
            records_of(&copy).map(Map::len).unwrap_or(0),
            1,
            "the record fetched before the error is kept"
        );
        assert_eq!(
            asked,
            [
                format!("{RECORD_URL}CVE-2026-0001"),
                format!("{RECORD_URL}CVE-2026-0002")
            ]
        );
    }

    fn published(url: &str) -> JsonAnswer {
        let id = url.rsplit('/').next().unwrap_or_default();
        let text = format!(
            r#"{{"cveMetadata":{{"cveId":"{id}","state":"PUBLISHED"}},"containers":{{"cna":{{}}}}}}"#
        );
        Ok((200, json::parse(text.as_bytes()).ok()))
    }

    #[test]
    fn a_long_run_is_saved_on_the_way() {
        // A damaged copy being rebuilt, with one record the service failed
        // on last time: every copy handed out on the way is a readable copy
        // that is still being rebuilt and still asks for that record last,
        // as if the run had stopped there.
        let wanted: BTreeSet<String> = (1..=60).map(|n| format!("CVE-2026-{n:04}")).collect();
        let mut copy = fresh_copy();
        copy.insert("retry".into(), Value::Array(vec!["CVE-2026-0007".into()]));
        let mut get = published;
        let mut pause = || {};
        let mut seen: Vec<String> = Vec::new();
        let mut steps: Vec<usize> = Vec::new();
        let mut progress = |p: Progress<'_>| match p {
            Progress::Planned(n) => seen.push(format!("planned {n}")),
            Progress::Asked { asked, planned } => {
                assert_eq!(planned, 60);
                steps.push(asked);
            }
            Progress::Partial {
                asked,
                planned,
                copy,
            } => {
                let n = records_of(copy).map(Map::len).unwrap_or(0);
                let retry = copy
                    .get("retry")
                    .and_then(Value::as_array)
                    .map(<[Value]>::len)
                    .unwrap_or(0);
                seen.push(format!(
                    "{asked} of {planned}: {n} records, rebuild {}, retry {retry}",
                    rebuilding(copy)
                ));
            }
        };
        let mut f = Fetch {
            get: &mut get,
            batch: None,
            pause: &mut pause,
            progress: &mut progress,
        };
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(
            err.is_none() && done.asked == 60 && done.left == 0,
            "{done:?}"
        );
        assert_eq!(
            seen,
            [
                "planned 60",
                "25 of 60: 25 records, rebuild true, retry 1",
                "50 of 60: 50 records, rebuild true, retry 1"
            ]
        );
        assert_eq!(
            steps,
            (0..60).collect::<Vec<_>>(),
            "told before each request"
        );
        assert!(
            !rebuilding(&copy) && copy.get("retry").is_none(),
            "{copy:?}"
        );
        assert_eq!(records_of(&copy).map(Map::len).unwrap_or(0), 60);
    }

    #[test]
    fn a_batch_is_judged_in_order() {
        // 25 records, fetched 10 at a time; the service refuses the 13th.
        // The answers after it in the same batch were fetched but are not
        // judged: as if never asked for, and the 13th is asked last next
        // time, exactly as one by one.
        let wanted: BTreeSet<String> = (1..=25).map(|n| format!("CVE-2026-{n:04}")).collect();
        let mut sizes: Vec<usize> = Vec::new();
        let mut batch = |urls: &[String]| -> Vec<JsonAnswer> {
            sizes.push(urls.len());
            urls.iter()
                .map(|u| {
                    if u.ends_with("CVE-2026-0013") {
                        Ok((503, None))
                    } else {
                        published(u)
                    }
                })
                .collect()
        };
        let mut one = |_: &str| -> JsonAnswer { Err(SourceError("not used".into())) };
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut one,
            batch: Some(&mut batch),
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let mut copy = Map::new();
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(err.is_some() && done.asked == 13, "{done:?}");
        assert_eq!(sizes, [10, 10]);
        assert_eq!(records_of(&copy).map(Map::len).unwrap_or(0), 12);
        assert_eq!(
            copy.get("retry")
                .and_then(Value::as_array)
                .map(<[Value]>::len),
            Some(1)
        );
        // The next run, all answering: 13 and the rest, the 13th last.
        let asked = std::cell::RefCell::new(Vec::<String>::new());
        let mut all = |urls: &[String]| -> Vec<JsonAnswer> {
            asked.borrow_mut().extend(urls.iter().cloned());
            urls.iter().map(|u| published(u)).collect()
        };
        let mut f = Fetch {
            get: &mut one,
            batch: Some(&mut all),
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(
            err.is_none() && done.asked == 13 && done.left == 0,
            "{done:?}"
        );
        assert_eq!(
            asked.borrow().last().map(String::as_str),
            Some(format!("{RECORD_URL}CVE-2026-0013").as_str())
        );
        assert_eq!(records_of(&copy).map(Map::len).unwrap_or(0), 25);
    }

    #[test]
    fn one_run_asks_for_all_it_needs() {
        // A ceiling of 150 a run once split the first 300 records over two
        // checks for no reason the service gives (it allows 25 000 a minute).
        let wanted: BTreeSet<String> = (1..=400).map(|n| format!("CVE-2026-{n:04}")).collect();
        let mut copy = Map::new();
        let mut get = published;
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut get,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let (done, err) = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        assert!(
            err.is_none() && done.asked == 400 && done.left == 0,
            "{done:?}"
        );
        // Past the ceiling the rest waits for the next run, and says so.
        let many: BTreeSet<String> = (1..=MAX_PER_RUN.saturating_add(5))
            .map(|n| format!("CVE-2026-{n:05}"))
            .collect();
        let mut copy = Map::new();
        let mut f = Fetch {
            get: &mut get,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let (done, _) = sync(&mut copy, &many, true, Timestamp(0), &mut f);
        assert!(done.asked == MAX_PER_RUN && done.left == 5, "{done:?}");
    }

    #[test]
    fn records_of_one_run_come_due_on_different_days() {
        let wanted: BTreeSet<String> = (1..=90).map(|n| format!("CVE-2026-{n:04}")).collect();
        let mut copy = Map::new();
        let mut get = published;
        let mut pause = || {};
        let mut f = Fetch {
            get: &mut get,
            batch: None,
            pause: &mut pause,
            progress: &mut |_| {},
        };
        let _ = sync(&mut copy, &wanted, true, Timestamp(0), &mut f);
        let mut due_on = Vec::new();
        for days in [
            REFRESH_DAYS.saturating_sub(1),
            REFRESH_DAYS,
            REFRESH_DAYS.saturating_add(1),
            REFRESH_DAYS.saturating_add(SPREAD_DAYS),
        ] {
            let mut c = copy.clone();
            let mut n = 0usize;
            let mut count = |url: &str| {
                n = n.saturating_add(1);
                published(url)
            };
            let mut f = Fetch {
                get: &mut count,
                batch: None,
                pause: &mut pause,
                progress: &mut |_| {},
            };
            let _ = sync(
                &mut c,
                &wanted,
                true,
                Timestamp(days.saturating_mul(DAY)),
                &mut f,
            );
            due_on.push(n);
        }
        let mut it = due_on.iter().copied();
        let mut next = || it.next().unwrap_or(usize::MAX);
        let (before, week, day_after, end) = (next(), next(), next(), next());
        assert_eq!(before, 0, "nothing is due before a week: {due_on:?}");
        assert!(week > 0 && week < 90 && day_after > week, "{due_on:?}");
        assert_eq!(end, 90, "all are due by the end of the spread: {due_on:?}");
    }

    #[test]
    fn distribution_versions() {
        assert!(distro_version("0:3.6.5-3.el10_2.20"));
        assert!(distro_version("1.2-3+deb12u1"));
        assert!(distro_version("2.0-1ubuntu1"));
        assert!(!distro_version("1.60.2"));
        assert!(!distro_version("2026.1.14150"));
        assert!(
            is_cve_id("CVE-2026-120831") && !is_cve_id("CVE-26-1") && !is_cve_id("CVE-2026-12a4")
        );
    }
}
