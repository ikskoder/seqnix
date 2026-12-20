//! One check: every source read (or found unreadable), the findings history
//! brought up to date, the notification sent, the status written.
//!
//! A source that could not be read is a failed row in the status, never
//! "nothing found": a run with one is not a full check and closes nothing
//! that depends on it. The two parts that reach out the most (the
//! name-match scan, `namematch.rs`, and the wording classifier,
//! `classifier.rs`) come in as functions, so a test can put its own in
//! their place. A defect in the classifier step costs that step only.
//!
//! A state file of the wrong shape ends the run as an internal error with
//! this tool's own text. The kernel versions in the status are in name
//! order, and the status and the report are printed by the caller. A feed
//! that changed shape is a failed row, also an EPSS file whose compressed
//! stream is damaged and a tracker score too large for a float (both once
//! escaped every handler). A panic, which the lints forbid, still ends
//! with the status written. A reader that closed the output pipe does not
//! stop the run. The name-match scan (`namematch.rs`) is due every
//! [`NAME_MATCH_EVERY_DAYS`] days. A run that is not due saves the status
//! when it sent the "check has been failing" notice (while it was saved
//! only with a finding, the notice came back on every timer run).

use crate::SourceError;
use crate::channels::{channels_info, detect_channel};
use crate::config::{Classifier, Config};
use crate::delayed::{DELAY_ROW, LIST_BYTES, LIST_SECONDS, delayed_detail, sync_all_delayed};
use crate::epss::{MAX_UNPACKED as EPSS_MAX_UNPACKED, gunzip, parse_epss};
use crate::findings::{CanResolve, Notify, deliver, merge_findings};
use crate::http::{get_json, http_get, http_get_since};
use crate::index::{Index, Net, releases_named, sync_index, unpack};
use crate::inventory::{Installed, Seen, kernel_versions, read_inventory};
use crate::json::{Map, Value};
use crate::kernel::{Fetch, sync_kernel};
use crate::kev::{SCHEMA, parse_kev};
use crate::matching::{
    CANARY_ATTRS, Cands, NvdRecords, attr_pnames, index_labels, kernel_releases, match_families,
    match_insecure, match_kernel, match_name_matches, match_tracker, rank,
};
use crate::pins::{PINS_FILE, PINS_ROW, Pin, Pins, pin_releases, pin_views, sync_pins};
use crate::records::{RECORDS_FILE, RECORDS_ROW, records_of};
use crate::releases::{Store, store_dir};
use crate::state::{cache_dir, load_json, save_json, state_dir};
use crate::text::clean;
use crate::time::{Timestamp, parse_iso};
use crate::tracker::{Progress, RECONCILE_DAYS, Walk, sync_tracker};
use crate::wording::{Wording, good_answer};
use nvdscan::nvd::Db;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const BACKFILL_DAYS: i64 = 90;
/// The scan is quick and the NVD changes feed reaches back 8 days, so it
/// runs every 3 days: a longer gap means downloading the whole NVD.
pub const NAME_MATCH_EVERY_DAYS: i64 = 3;
/// The status row of the name-match scan.
pub const NAME_MATCH_ROW: &str = "name match (NVD)";
/// Its last result.
const NAME_MATCH_FILE: &str = "namematch.json";
pub const DUE_AFTER_HOURS: i64 = 20;
/// The first retry after a check that was not full; each further one in a
/// row waits twice as long, up to [`DUE_AFTER_HOURS`]. A source that stays
/// down (or a machine without derivation files for the name match) would
/// otherwise download everything again at every tick of the timer.
pub const RETRY_AFTER_HOURS: i64 = 2;
/// The name-match row while the settings cannot be read.
const NOT_RUN_SETTINGS: &str = "not run: the settings cannot be read";
/// In the status: how many checks in a row were not full.
const INCOMPLETE_RUNS: &str = "incomplete_runs";
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";

const HOUR_MICROS: i64 = 3_600_000_000;
const DAY_MICROS: i64 = 86_400_000_000;
/// Between two tracker pages. The tracker allows anonymous clients 30
/// requests a minute (`API_THROTTLE_ANONYMOUS` in its settings.py); 2.5 s
/// plus the answer stays near 20, so two machines behind one address
/// starting together are not refused.
const TRACKER_PACE: Duration = Duration::from_millis(2500);
/// From this many record requests in one run a manual check says how far
/// it is (about ten seconds and more): it printed nothing for minutes
/// once and was taken for hung.
const LONG_RECORD_RUN: usize = 20;
const KERNEL_PACE: Duration = Duration::from_millis(500);
const HTTP_TIME: Duration = Duration::from_secs(180);

/// The sources without which a run is no full check. The channel index
/// is one too (the owner's choice): a channel of the settings that
/// does not exist, or an index that could not be had for a week, hides the
/// insecure marks and the update advice, and the run was still called a
/// full check. A channel that cannot be asked while its copy is recent is
/// no failure (`index::TRUSTED_DAYS`).
pub const CRITICAL_SOURCES: [&str; 7] = [
    "system",
    "nixpkgs tracker",
    "KEV",
    "EPSS",
    "kernel",
    "name check",
    "channel index",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameMatchMode {
    Auto,
    Now,
    Skip,
}

#[derive(Clone, Debug)]
pub struct CheckArgs {
    /// Exit if a check ran recently (for the timer).
    pub only_if_due: bool,
    pub quiet: bool,
    pub name_match: NameMatchMode,
    pub backfill_days: i64,
}

/// Set while a step runs whose defect costs only that step (the wording
/// classifier), so the panic message does not say the check stopped.
pub static CONTAINED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The name-match scan uses the resolved roots and the validated KEV
/// copy. Null means that unreadable NVD records cannot be cleared.
pub type NameMatchScan<'a> = &'a mut dyn FnMut(
    &BTreeMap<String, String>,
    &Value,
    &mut dyn FnMut(&str),
) -> Result<Value, SourceError>;

/// The wording classifier: tracker issues, the settings, the stored answers
/// (changed in place), the time, and whether the tracker copy is whole (only
/// then may answers for texts no longer in it be dropped). Returns how many
/// texts were asked and how many are left for the next run.
pub type WordingStep<'a> = &'a mut dyn FnMut(
    &Map,
    &Classifier,
    &mut Map,
    Timestamp,
    bool,
) -> Result<(u64, u64), SourceError>;

/// Draws the lines of the steps that are running, below the printed lines,
/// in place of those it drew before (none clears them).
pub type Live<'a> = &'a mut dyn FnMut(&[String]);

/// What a check needs from outside.
pub struct Hooks<'a> {
    /// The time; a test fixes it.
    pub clock: &'a dyn Fn() -> Timestamp,
    /// Reads the settings. A check keeps the first good reading for the
    /// whole run and tries again after a failed one.
    pub config: &'a dyn Fn() -> Result<Config, SourceError>,
    pub notify: Notify<'a>,
    pub name_match: NameMatchScan<'a>,
    pub wording: WordingStep<'a>,
    /// Pauses between requests (none under test fixtures).
    pub pause: &'a mut dyn FnMut(Duration),
    /// A line for the terminal.
    pub out: &'a mut dyn FnMut(&str),
    /// Whether the lines of the terminal may carry colours.
    pub color: bool,
    /// Draws what the running steps are doing, in place. None when the
    /// output is no terminal: a long step prints a line now and then.
    pub live: Option<Live<'a>>,
}

/// What this check knows when it is done.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Exit code: 1 when the run ended in an internal error, or could not
    /// even start or save its result.
    pub code: i32,
    /// True when a check ran (not "already running", not "not due").
    pub ran: bool,
    /// Why the run could not start or save its result (for the error
    /// output: the status file may be what could not be written).
    pub problem: Option<String>,
    /// The lock, held until the caller has printed the status and built the
    /// report.
    pub lock: Option<std::fs::File>,
}

impl Outcome {
    fn failed(problem: String) -> Outcome {
        Outcome {
            code: 1,
            problem: Some(problem),
            ..Outcome::default()
        }
    }
}

fn fixtures() -> bool {
    std::env::var_os("SEQNIX_TEST_FIXTURES").is_some_and(|v| !v.is_empty())
}

/// A "this cannot be real data" threshold; tiny under test fixtures.
fn floor(n: usize) -> usize {
    if fixtures() { 1 } else { n }
}

fn spath(name: &str) -> PathBuf {
    state_dir().join(name)
}

fn cpath(name: &str) -> PathBuf {
    cache_dir().join(name)
}

/// The status row of the NVD's version ranges. Never a reason for an
/// incomplete check: the ranges only raise.
const NVD_ROW: &str = "NVD ranges";
/// The running line while nix-store is asked which programs use each
/// finding (no row of its own: it is part of matching, not a source).
const USERS_STEP: &str = "used by";
/// In the state directory: the NVD records the last good reading used.
const NVD_KEPT: &str = "nvdranges.txt";

/// The NVD's records of the CVEs the matching may ask about (those of the
/// tracker copy and of KEV), from the name-match scan's copy: no request is
/// made for them. The NVD only raises what is still open
/// (matching::nvd_raise). A copy that is gone or cannot be read is "could
/// not look", not "nothing to raise": the records the last good reading
/// used are kept in the state directory and used instead, so a finding the
/// NVD raised does not fall back for a run.
/// `wanted_kev` names the KEV CVEs to read (an old but whole copy too: an
/// exact KEV range must not fall back because the download failed), `kev`
/// is the catalogue that may clear an unreadable record and allow the kept
/// ranges to be written again: a fresh or downloaded one only, else Null.
fn nvd_for(
    issues: &Map,
    wanted_kev: &Value,
    kev: &Value,
    now: Timestamp,
    rec: &mut Recorder,
) -> NvdRecords {
    let mut ids: HashSet<String> = HashSet::new();
    for it in issues.values() {
        for s in it.get("sug").and_then(Value::as_array).unwrap_or_default() {
            if let Some(c) = s.get("cve").and_then(Value::as_str) {
                ids.insert(c.to_string());
            }
        }
    }
    if let Some(e) = wanted_kev.get("entries").and_then(Value::as_object) {
        ids.extend(e.iter().map(|(k, _)| k.to_string()));
    }
    let to_map = |db: &Db| -> NvdRecords {
        db.iter()
            .filter(|c| !c.nodes.is_empty())
            .map(|c| (c.id.clone(), c.clone()))
            .collect()
    };
    // What a reading of the copy would give depends on the copy's files and
    // the CVEs asked for: while both stay the same, the records kept from
    // the last good reading are that reading (the copy is some 70 MB: read
    // at every check, and the kept file written again, it cost every check).
    let basis =
        crate::namematch::copy_stamp(&cpath("nvd"), crate::time::civil_year(now)).map(|stamp| {
            let mut wanted: Vec<&String> = ids.iter().collect();
            wanted.sort();
            let mut text = stamp;
            for id in wanted {
                text.push('\n');
                text.push_str(id);
            }
            crate::hash::hex(&crate::hash::sha256(text.as_bytes()))
        });
    // The header first: a file of another reading is not parsed for this.
    let same_reading = |data: &[u8]| -> bool {
        let first = data.split(|c| *c == b'\n').next().unwrap_or_default();
        crate::json::parse(first).is_ok_and(|h| {
            basis.is_some() && h.get("basis").and_then(Value::as_str) == basis.as_deref()
        })
    };
    if let Ok(data) = std::fs::read(spath(NVD_KEPT))
        && same_reading(&data)
        && let Ok((header, db)) = Db::load_only(&data, &|id| ids.contains(id))
        && let Some(covered) = header.get("covered").and_then(Value::as_str)
    {
        let records = to_map(&db);
        let detail = format!(
            "records with versions: {}, NVD copy up to {}",
            records.len(),
            crate::text::clean(covered, 10)
        );
        rec.record(NVD_ROW, true, &detail, "");
        return records;
    }
    // The records a good reading used: Ok(None) when there are none yet.
    let kept = || -> Result<Option<(String, NvdRecords)>, ()> {
        let data = match std::fs::read(spath(NVD_KEPT)) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        let (header, db) = Db::load_only(&data, &|id| ids.contains(id)).map_err(|_| ())?;
        let saved = header
            .get("saved")
            .and_then(Value::as_str)
            .ok_or(())?
            .chars()
            .take(10)
            .collect();
        Ok(Some((saved, to_map(&db))))
    };
    let why =
        match crate::namematch::nvd_records(&cpath("nvd"), crate::time::civil_year(now), &ids, kev)
        {
            Ok(Some((list, covered))) => {
                let mut db = Db::new();
                for c in list.into_iter().filter(|c| !c.nodes.is_empty()) {
                    db.put(c, nvdscan::nvd::Replace::Always);
                }
                let records = to_map(&db);
                let mut header = Map::new();
                header.insert("saved".into(), now.iso().into());
                header.insert("covered".into(), covered.as_str().into());
                if let Some(b) = &basis {
                    header.insert("basis".into(), b.as_str().into());
                }
                let detail = format!(
                    "records with versions: {}, NVD copy up to {covered}",
                    records.len()
                );
                // A partial list must not evict kept ranges needed when
                // the missing source is available again.
                let saved = if issues.is_empty() || !kev.get("entries").is_some_and(Value::truthy) {
                    Ok(())
                } else {
                    crate::namematch::write_atomic(
                        &spath(NVD_KEPT),
                        &db.save(&Value::Object(header)),
                    )
                };
                match saved {
                    Ok(()) => rec.record(NVD_ROW, true, &detail, ""),
                    Err(_) => rec.record(
                        NVD_ROW,
                        false,
                        "",
                        &format!("{detail}, used, but the copy of the ranges could not be saved"),
                    ),
                }
                return records;
            }
            Ok(None) => None,
            Err(_) => Some("the local copy of the NVD cannot be read"),
        };
    let why_text = why.unwrap_or("the name match has no copy of the NVD (not run yet, or removed)");
    match kept() {
        Ok(Some((saved, records))) => {
            rec.record(
                NVD_ROW,
                false,
                "",
                &format!("{why_text}, the ranges kept on {saved} are used"),
            );
            records
        }
        // Never had a copy and never kept one: nothing to say.
        Ok(None) if why.is_none() => {
            rec.pop(NVD_ROW);
            NvdRecords::new()
        }
        Ok(None) => {
            rec.record(
                NVD_ROW,
                false,
                "",
                &format!("{why_text}, nothing is raised by it"),
            );
            NvdRecords::new()
        }
        Err(()) => {
            rec.record(
                NVD_ROW,
                false,
                "",
                &format!("{why_text}, and the ranges kept before cannot be read either: nothing is raised by it"),
            );
            NvdRecords::new()
        }
    }
}

/// Whether the lock file was changed after the running system was switched
/// to (the time of the link `/run/current-system`, which a boot sets too:
/// that only costs a "rebuild" advice, never makes one up; under test fixtures
/// `SEQNIX_TEST_SYSTEM_SWITCHED`, an ISO time, or not known). Not known is
/// "no": the advice "the lock already holds the fix, rebuild" needs it.
fn lock_newer_than_system(lock_file: &str) -> bool {
    let micros = |t: std::time::SystemTime| {
        t.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
    };
    let lock = std::fs::metadata(crate::channels::expand_home(lock_file))
        .and_then(|m| m.modified())
        .ok()
        .and_then(micros);
    let system = match std::env::var("SEQNIX_TEST_SYSTEM_SWITCHED") {
        Ok(t) => parse_iso(&t).map(|t| t.0),
        Err(_) if fixtures() => None,
        Err(_) => std::fs::symlink_metadata("/run/current-system")
            .and_then(|m| m.modified())
            .ok()
            .and_then(micros),
    };
    matches!((lock, system), (Some(l), Some(s)) if l > s)
}

/// `load_json(path, default)`, with "cannot be read" as None.
fn load(path: &Path, default: Value) -> Option<Value> {
    load_json(path, default).ok()
}

fn as_map(v: Value) -> Map {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// Saving: a state file that cannot be written fails the run, as an
/// exception from `save_json` did.
fn save(path: &Path, v: &Value) -> Result<(), SourceError> {
    save_json(path, v).map_err(|e| {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        SourceError(format!("cannot write {name}: {e}"))
    })
}

fn save_map(path: &Path, m: &Map) -> Result<(), SourceError> {
    save(path, &Value::Object(m.clone()))
}

/// What an older version kept in the entries of `pkgindex.json` (the names
/// and marks themselves, now files of the store): dropped as the file is
/// read, so the next save leaves only the entries. True when one was there.
fn drop_old_index_fields(index: &mut Map) -> bool {
    let labels: Vec<String> = index.iter().map(|(k, _)| k.to_string()).collect();
    let mut found = false;
    for label in labels {
        let Some(Value::Object(e)) = index.get_mut(&label) else {
            continue;
        };
        for k in ["names", "insecure", "fetched"] {
            found |= e.remove(k).is_some();
        }
        if let Some(Value::Object(d)) = e.get_mut("delayed") {
            for k in ["names", "same"] {
                found |= d.remove(k).is_some();
            }
        }
    }
    found
}

fn damaged(what: &str) -> SourceError {
    SourceError(format!("the local copy of {what} is damaged"))
}

/// The last name-match result. A file that cannot be read is no result.
fn load_name_match() -> Map {
    as_map(load(&spath(NAME_MATCH_FILE), Value::Object(Map::new())).unwrap_or(Value::Null))
}

/// History events of older builds of this tool in today's words: a level
/// named with the words shown before ("found, level: watch"), or a change
/// from a level that could not be read (see [`old_level_event`]). Done on
/// every reading.
pub fn reword_old_events(store: &mut Map) {
    let Some(Value::Object(fs)) = store.get_mut("findings") else {
        return;
    };
    // Before any check of the shape: whatever is not an event text of the
    // tool's own is left exactly as it is, for the code that judges it.
    let keys: Vec<String> = fs.iter().map(|(k, _)| k.to_string()).collect();
    for k in keys {
        let Some(Value::Array(events)) = fs
            .get_mut(&k)
            .and_then(Value::as_object_mut)
            .and_then(|f| f.get_mut("events"))
        else {
            continue;
        };
        for e in events {
            let Some(Value::String(text)) = e.as_object_mut().and_then(|e| e.get_mut("text"))
            else {
                continue;
            };
            if let Some(new) = old_level_event(text) {
                *text = new;
            }
        }
    }
}

/// An event text as the tool writes it today. Only the two whole texts the
/// tools write about a level ("found, level: W" and "level raised|lowered:
/// W → W", where the first W may be "?"), and only when one of the old
/// words "watch" or "info" is in it, or the first W is "?": anything else is
/// None, so no other text can change and a text already in today's words
/// stays (the old and the new words do not overlap). The old words become
/// "medium" and "low", and a change from "?" becomes "level set: W" (from
/// a level that could not be read, "raised" or "lowered" was a guess).
fn old_level_event(text: &str) -> Option<String> {
    fn new(w: &str) -> Option<&str> {
        match w {
            "watch" => Some("medium"),
            "info" => Some("low"),
            "high" | "critical" => Some(w),
            _ => None,
        }
    }
    let old = |w: &str| matches!(w, "watch" | "info");
    if let Some(w) = text.strip_prefix("found, level: ") {
        return old(w).then(|| format!("found, level: {}", new(w).unwrap_or(w)));
    }
    for head in ["level raised: ", "level lowered: "] {
        let Some((was, now)) = text
            .strip_prefix(head)
            .and_then(|r| r.split_once(" \u{2192} "))
        else {
            continue;
        };
        if was == "?" {
            let now = match now {
                "medium" | "low" => now,
                _ => new(now)?,
            };
            return Some(format!("level set: {now}"));
        }
        if !(old(was) || old(now)) {
            return None;
        }
        return Some(format!("{head}{} \u{2192} {}", new(was)?, new(now)?));
    }
    None
}

/// `s[:n]` of a text.
fn first(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// The source rows of the status, and the line each one prints.
struct Recorder<'s, 'o> {
    status: &'s mut Map,
    now_s: String,
    quiet: bool,
    out: &'o mut dyn FnMut(&str),
    color: bool,
    live: Option<Live<'o>>,
    /// The running steps and what each is doing, drawn by `live`.
    active: Vec<(String, String)>,
    /// Lines of the row printed last, 0 when another line came after it.
    prev_rows: usize,
}

impl Recorder<'_, '_> {
    fn sources(&mut self) -> Option<&mut Map> {
        object_at(self.status, "sources")
    }

    fn ok(&self, name: &str) -> bool {
        self.status
            .get("sources")
            .and_then(|s| s.get(name))
            .and_then(|s| s.get("ok"))
            .is_some_and(Value::truthy)
    }

    fn has(&self, name: &str) -> bool {
        self.status
            .get("sources")
            .and_then(Value::as_object)
            .is_some_and(|s| s.contains_key(name))
    }

    fn pop(&mut self, name: &str) {
        if let Some(s) = self.sources() {
            s.remove(name);
        }
    }

    fn log(&mut self, line: &str) {
        self.prev_rows = 0;
        self.say(line);
    }

    fn say(&mut self, line: &str) {
        if !self.quiet {
            (self.out)(line);
        }
    }

    /// What a running step is doing, drawn in place where the output is a
    /// terminal. False when it is not: the caller prints a line now and then
    /// instead. Quiet draws nothing and needs no lines either.
    fn step(&mut self, name: &str, what: &str) -> bool {
        if self.quiet {
            return true;
        }
        if self.live.is_none() {
            return false;
        }
        match self.active.iter_mut().find(|(n, _)| n == name) {
            Some(a) => a.1 = what.to_string(),
            None => self.active.push((name.to_string(), what.to_string())),
        }
        self.show();
        true
    }

    /// The step is done: its line goes.
    fn end(&mut self, name: &str) {
        let before = self.active.len();
        self.active.retain(|(n, _)| n != name);
        if self.active.len() != before {
            self.show();
        }
    }

    fn show(&mut self) {
        let lines: Vec<String> = self
            .active
            .iter()
            .map(|(n, w)| crate::display::step_line(n, w))
            .collect();
        if let Some(live) = self.live.as_mut() {
            live(&lines);
        }
    }

    fn record(&mut self, name: &str, ok: bool, detail: &str, error: &str) {
        let now_s = self.now_s.clone();
        let Some(s) = self.sources().and_then(|sources| object_at(sources, name)) else {
            return;
        };
        s.insert("ok".into(), ok.into());
        s.insert("at".into(), now_s.as_str().into());
        let kept = s.get("detail").cloned().unwrap_or_else(|| "".into());
        s.insert("detail".into(), if ok { detail.into() } else { kept });
        let err = if ok { String::new() } else { clean(error, 200) };
        s.insert("error".into(), err.as_str().into());
        let fails = if ok {
            0
        } else {
            s.get("fails")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .saturating_add(1)
        };
        s.insert("fails".into(), Value::from(fails));
        if ok {
            s.insert("ok_at".into(), now_s.as_str().into());
        }
        let text = if ok { detail } else { err.as_str() };
        self.end(name);
        let lines = crate::display::source_lines(name, ok, text, self.color);
        if crate::display::row_gap(self.prev_rows, lines.len()) {
            self.say("");
        }
        self.prev_rows = lines.len();
        for line in lines {
            self.say(&line);
        }
    }

    fn fail(&mut self, name: &str, e: &SourceError) {
        self.record(name, false, "", &e.0);
    }
}

/// `m.setdefault(key, {})`, where a value that is not an object is
/// replaced (a damaged status file).
fn object_at<'a>(m: &'a mut Map, key: &str) -> Option<&'a mut Map> {
    if !matches!(m.get(key), Some(Value::Object(_))) {
        m.insert(key.to_string(), Value::Object(Map::new()));
    }
    match m.get_mut(key) {
        Some(Value::Object(x)) => Some(x),
        _ => None,
    }
}

fn str_of<'a>(v: &'a Map, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// Is a check due: never tried, or the last success is old and the last
/// try is not recent, or there was no success and the last try is not
/// recent. "Recent" grows with the checks in a row that were not full: 2,
/// 4, 8, 16, then 20 hours.
fn due(status: &Map, now: Timestamp) -> bool {
    let when = |k: &str| status.get(k).and_then(Value::as_str).and_then(parse_iso);
    let Some(last) = when("last_attempt") else {
        return true;
    };
    let since_last = now.0.saturating_sub(last.0);
    let retry = since_last > retry_wait_hours(status).saturating_mul(HOUR_MICROS);
    match when("last_success") {
        Some(ok) => {
            now.0.saturating_sub(ok.0) > DUE_AFTER_HOURS.saturating_mul(HOUR_MICROS) && retry
        }
        None => retry,
    }
}

/// Hours to wait after the last try: [`RETRY_AFTER_HOURS`] doubled for each
/// check in a row that was not full beyond the first, at most
/// [`DUE_AFTER_HOURS`]. A count that cannot be read is one.
fn retry_wait_hours(status: &Map) -> i64 {
    let n = status
        .get(INCOMPLETE_RUNS)
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .clamp(1, 16);
    let doublings = u32::try_from(n.saturating_sub(1)).unwrap_or(0);
    RETRY_AFTER_HOURS
        .saturating_mul(2_i64.saturating_pow(doublings))
        .min(DUE_AFTER_HOURS)
}

/// The effective user id, from `/proc/self/status` (no libc here).
fn effective_uid() -> Option<u32> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = text.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// What this run cost the machine, from /proc (no libc here): wall and CPU
/// seconds (its own, and that of the programs it ran and waited for: curl,
/// gzip, brotli, nix-store), the peak of its own memory, and what it read
/// and wrote on disk. Kept in the status, shown by `seqnix status`, so the
/// cost is seen on every machine and a regression shows. Linux counts CPU in
/// ticks of 1/100 s for these fields (USER_HZ).
pub fn run_cost(started: std::time::Instant) -> Map {
    let mut out = Map::new();
    let num = |x: f64| {
        crate::json::Number::from_f64((x * 10.0).round() / 10.0).map_or(Value::Null, Value::Number)
    };
    out.insert("wall_s".into(), num(started.elapsed().as_secs_f64()));
    if let Ok(stat) = std::fs::read_to_string("/proc/self/stat") {
        // The fields after the command name in parentheses, which may hold spaces.
        let rest = stat.rsplit_once(") ").map_or("", |(_, r)| r);
        let f: Vec<f64> = rest.split(' ').map(|x| x.parse().unwrap_or(0.0)).collect();
        // utime, stime, cutime, cstime are fields 14 to 17, here 11 to 14 from 0.
        let tick = |i: usize| f.get(i).copied().unwrap_or(0.0) / 100.0;
        out.insert("cpu_s".into(), num(tick(11) + tick(12)));
        out.insert("children_cpu_s".into(), num(tick(13) + tick(14)));
    }
    let kb = |text: &str, key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.split_whitespace().next()?.parse::<f64>().ok())
    };
    if let Ok(status) = std::fs::read_to_string("/proc/self/status")
        && let Some(peak) = kb(&status, "VmHWM:")
    {
        out.insert("peak_mb".into(), num(peak / 1024.0));
    }
    if let Ok(io) = std::fs::read_to_string("/proc/self/io") {
        let mb = |key: &str| kb(&io, key).map(|b| b / 1_048_576.0);
        if let Some(r) = mb("read_bytes:") {
            out.insert("read_mb".into(), num(r));
        }
        if let Some(w) = mb("write_bytes:") {
            out.insert("written_mb".into(), num(w));
        }
    }
    out
}

/// Run one check.
pub fn check(args: &CheckArgs, hooks: &mut Hooks) -> Outcome {
    let started = std::time::Instant::now();
    if crate::state::shared_dir().is_some() {
        return Outcome::failed(
            "on this computer the check runs as the system service seqnix, about once a day. \
             To run it now, an administrator runs: systemctl start seqnix"
                .into(),
        );
    }
    let service = crate::state::is_service();
    for (dir, what) in [(state_dir(), "state"), (cache_dir(), "cache")] {
        // The service's state folder is read by every user.
        let mode = if service && what == "state" {
            0o755
        } else {
            0o700
        };
        if let Err(e) = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(dir)
        {
            return Outcome::failed(format!("cannot create the {what} directory: {e}"));
        }
    }
    // The service's files must stay its own: root running a check there
    // would leave files the service can no longer replace.
    if service {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(state_dir()).map(|m| m.uid()).ok();
        if owner.is_none() || owner != effective_uid() {
            return Outcome::failed(
                "the check of the system service runs only as the owner of its state folder: \
                 start it with systemctl start seqnix"
                    .into(),
            );
        }
    }
    // Opened, never emptied: one that exists stays as it is.
    use std::os::unix::fs::OpenOptionsExt;
    let lock = match std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(spath("lock"))
    {
        Ok(f) => f,
        Err(e) => return Outcome::failed(format!("cannot create the lock file: {e}")),
    };
    // Any refusal of the lock (taken, or not supported) is "already
    // running".
    if lock.try_lock().is_err() {
        (hooks.out)("seqnix: a check is already running");
        return Outcome::default();
    }
    let now = (hooks.clock)();
    let now_s = now.iso();
    let mut status =
        as_map(load(&spath("status.json"), Value::Object(Map::new())).unwrap_or(Value::Null));
    if !status.contains_key("installed_at") {
        status.insert("installed_at".into(), now_s.as_str().into());
    }
    let ignores =
        as_map(load(&spath("ignore.json"), Value::Object(Map::new())).unwrap_or(Value::Null));

    if args.only_if_due && !due(&status, now) && service {
        // Nothing to deliver here: users' own units do that. Settings mended
        // since the last run stop showing as broken to every user now, not
        // at the next due run.
        let broken = status
            .get("sources")
            .and_then(Value::as_object)
            .is_some_and(|s| s.contains_key("settings"));
        if broken && (hooks.config)().is_ok() {
            if let Some(Value::Object(s)) = status.get_mut("sources") {
                s.remove("settings");
            }
            if let Err(e) = save_map(&spath("status.json"), &status) {
                return Outcome::failed(e.0);
            }
        }
        return Outcome {
            lock: Some(lock),
            ..Outcome::default()
        };
    }
    if args.only_if_due && !due(&status, now) {
        // Not due, but a finding from a run that had no desktop to notify
        // (before login, right after boot) still has to be delivered.
        // A history that cannot be read is left for the next run; one of the
        // wrong shape, or a file that cannot be written, ends it. The status
        // is saved also when only the "check has been failing" notice went
        // out.
        if let Some(Value::Object(mut store)) =
            load(&spath("findings.json"), Value::Object(Map::new()))
        {
            let told = status.get("stale_notified").cloned();
            let mut ignores = ignores.clone();
            if let Ok(cfg) = (hooks.config)() {
                crate::config::add_machine_ignores(&mut ignores, &store, &cfg);
            }
            let saved =
                deliver(&mut store, &ignores, &mut status, now, hooks.notify).and_then(|sent| {
                    if sent {
                        save_map(&spath("findings.json"), &store)?;
                    }
                    if sent || status.get("stale_notified") != told.as_ref() {
                        save_map(&spath("status.json"), &status)?;
                    }
                    Ok(())
                });
            if let Err(e) = saved {
                return Outcome::failed(e.0);
            }
        }
        // Settings mended since the last run: do not keep saying they are broken.
        let broken = status
            .get("sources")
            .and_then(Value::as_object)
            .is_some_and(|s| s.contains_key("settings"));
        if broken && (hooks.config)().is_ok() {
            if let Some(Value::Object(s)) = status.get_mut("sources") {
                s.remove("settings");
            }
            if let Err(e) = save_map(&spath("status.json"), &status) {
                return Outcome::failed(e.0);
            }
        }
        return Outcome {
            lock: Some(lock),
            ..Outcome::default()
        };
    }

    status.insert("last_attempt".into(), now_s.as_str().into());
    let crashed = {
        let mut rec = Recorder {
            status: &mut status,
            now_s: now_s.clone(),
            quiet: args.quiet,
            out: &mut *hooks.out,
            color: hooks.color,
            live: hooks.live.as_mut().map(|b| &mut **b as Live<'_>),
            active: Vec::new(),
            prev_rows: 0,
        };
        rec.sources();
        let mut steps = Steps {
            config: hooks.config,
            notify: &mut *hooks.notify,
            name_match: &mut *hooks.name_match,
            wording: &mut *hooks.wording,
            pause: &mut *hooks.pause,
        };
        // A defect that panics still ends with the status written and the
        // run counted as failed.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run(args, now, &ignores, &mut rec, &mut steps)
        }))
        .unwrap_or_else(|_| Err(SourceError("a defect in the tool stopped the check".into())));
        // A step an error stopped leaves no line behind.
        rec.active.clear();
        rec.show();
        match result {
            Ok(()) => {
                rec.pop("internal error");
                false
            }
            Err(e) => {
                rec.record("internal error", false, "", &e.0);
                true
            }
        }
    };
    // Full when this run set the last success, or only catching up: no
    // wait. A source that failed (or a run that crashed): one more in a row.
    let failed = crashed || status.get("sources_failed").is_none_or(Value::truthy);
    if status.get("last_success").and_then(Value::as_str) == Some(now_s.as_str()) || !failed {
        status.remove(INCOMPLETE_RUNS);
    } else {
        let n = status
            .get(INCOMPLETE_RUNS)
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .clamp(0, 1000)
            .saturating_add(1);
        status.insert(INCOMPLETE_RUNS.into(), Value::from(n));
    }
    status.insert("schema".into(), Value::from(SCHEMA));
    status.insert("finished".into(), (hooks.clock)().iso().into());
    status.insert("cost".into(), Value::Object(run_cost(started)));
    if let Err(e) = save_map(&spath("status.json"), &status) {
        return Outcome::failed(e.0);
    }
    Outcome {
        code: i32::from(crashed),
        ran: true,
        problem: None,
        lock: Some(lock),
    }
}

/// The hooks the body of a check uses (the terminal goes to the recorder).
struct Steps<'a, 'b> {
    config: &'a dyn Fn() -> Result<Config, SourceError>,
    notify: Notify<'b>,
    name_match: NameMatchScan<'b>,
    wording: WordingStep<'b>,
    pause: &'b mut dyn FnMut(Duration),
}

/// The body of a check: every error that comes out of here is an internal
/// error of the run; the expected failures of sources are rows.
#[allow(clippy::too_many_lines)]
fn run(
    args: &CheckArgs,
    now: Timestamp,
    ignores: &Map,
    rec: &mut Recorder,
    steps: &mut Steps,
) -> Result<(), SourceError> {
    let now_s = now.iso();
    // The settings: the first good reading is used for the whole run; a
    // failed one is tried again at the next use.
    let first_read = (steps.config)();
    // The NVD switch, read once from that first reading: every part of the
    // run (scan, ranges, removal, closing) takes the same answer. None:
    // settings that cannot be read, so the copies and findings stay as they
    // were and nothing is downloaded.
    let nvd_on: Option<bool> = first_read.as_ref().ok().map(|c| c.nvd);
    // The EPSS score from which an affected version is high; broken settings
    // keep the default (the run is no full check then anyway).
    let epss_threshold = first_read
        .as_ref()
        .map_or(crate::matching::EPSS_THRESHOLD, |c| c.epss_threshold);
    let config = |steps: &Steps| match &first_read {
        Ok(c) => Ok(c.clone()),
        Err(_) => (steps.config)(),
    };
    // --- settings. Broken settings are a source that could not be read,
    // not a crash: the feeds are still fetched, the cached index is still
    // used and what was found earlier is still delivered.
    rec.pop("matching"); // the earlier name of "name check"
    match &first_read {
        Ok(_) => rec.pop("settings"),
        Err(e) => rec.fail("settings", e),
    }

    // --- inventory: without it nothing below means anything
    let mut installed: Option<Installed> = None;
    let mut kvers: BTreeMap<String, String> = BTreeMap::new();
    rec.step("system", "reading the installed packages\u{2026}");
    match read_inventory(floor(200)) {
        Ok(found) => {
            kvers = kernel_versions(&found.resolved);
            let shown: BTreeSet<&str> = kvers.values().map(String::as_str).collect();
            let shown: Vec<&str> = shown.into_iter().collect();
            let kernel = if shown.is_empty() {
                "?".to_string()
            } else {
                shown.join(", ")
            };
            rec.record(
                "system",
                true,
                &format!("packages: {}, kernel: {kernel}", found.inv.len()),
                "",
            );
            installed = Some(found);
        }
        Err(e) => rec.fail("system", &e),
    }

    // --- tracker. A copy that cannot be read is not "no issues": until a
    // full walk has replaced it, nothing may be closed on its strength.
    let (mut issues_cache, issues_loaded) =
        match load_json(&spath("issues.json"), Value::Object(Map::new())) {
            Ok(v) => (as_map(v), true),
            Err(_) => (Map::new(), false),
        };
    // A start of the window outside the calendar (years 1 to 9999) ends
    // the run there: nothing of the tracker is saved.
    const YEAR_1: i64 = -62_135_596_800_000_000;
    const YEAR_10000: i64 = 253_402_300_800_000_000;
    let start = args
        .backfill_days
        .checked_mul(DAY_MICROS)
        .and_then(|back| now.0.checked_sub(back));
    let Some(start) = start.filter(|s| (YEAR_1..YEAR_10000).contains(s)) else {
        return Err(SourceError(format!(
            "a tracker window of {} days does not fit the calendar",
            args.backfill_days
        )));
    };
    let reconcile_days = first_read
        .as_ref()
        .map_or(RECONCILE_DAYS, |c| c.tracker_reconcile_days);
    let walked = {
        let pause = &mut *steps.pause;
        let mut get = |url: &str, shown: &str| {
            rec.step("nixpkgs tracker", shown);
            // A page now holds up to 100 expanded issues, ten times as many.
            http_get(url, 40 << 20, HTTP_TIME, "application/json", true)
        };
        let mut wait = || {
            if !fixtures() {
                pause(TRACKER_PACE);
            }
        };
        let mut walk = Walk {
            get: &mut get,
            pause: &mut wait,
        };
        sync_tracker(
            &mut issues_cache,
            Timestamp(start),
            now,
            reconcile_days,
            &mut walk,
        )
    };
    issues_cache.insert("schema".into(), Value::from(SCHEMA));
    save_map(&spath("issues.json"), &issues_cache)?;
    let issues = issues_cache
        .remove("issues")
        .map(as_map)
        .unwrap_or_default();
    let tracker_pending = matches!(walked, Ok(Progress::More(_)));
    match walked {
        Ok(Progress::More(pages)) => rec.record(
            "nixpkgs tracker",
            false,
            "",
            &format!("read {pages} pages, will continue in the next run"),
        ),
        Ok(Progress::Complete(pages)) => {
            let back = issues_cache
                .get("watermark")
                .and_then(Value::as_object)
                .map_or("", |m| str_of(m, "complete_back_to"));
            let count = issues.len();
            rec.record(
                "nixpkgs tracker",
                true,
                &format!(
                    "issues: {count}, complete since {}, pages requested: {pages}",
                    first(back, 10)
                ),
                "",
            )
        }
        Err(e) => rec.fail("nixpkgs tracker", &e),
    }
    // Only a successful walk on an intact copy may discard classifier
    // answers or CVE records that the tracker no longer names.
    let tracker_whole = issues_loaded && rec.ok("nixpkgs tracker");

    // --- wording of the records, by a classifier when one is set up.
    // Before any matching and without the inventory, on purpose.
    let (mut wcache, wcache_read) =
        match load_json(&spath("wording.json"), Value::Object(Map::new())) {
            Ok(v) => (as_map(v), true),
            Err(_) => (Map::new(), false), // every text reads as "not asked" until asked again
        };
    let mut on = false;
    let mut threshold = 0.9;
    match config(steps) {
        Err(_) => {
            // Settings that cannot be read are not "the classifier was
            // switched off": nothing is asked, and the stored answers go on
            // being used. A file that cannot be read may have said "on".
            if wcache.get("on") == Some(&Value::Bool(true)) || !wcache_read {
                on = true;
                threshold = wcache
                    .get("threshold")
                    .and_then(Value::as_number)
                    .filter(|n| !n.is_int())
                    .and_then(|n| n.as_f64())
                    .filter(|t| (0.5..=0.99).contains(t))
                    .unwrap_or(0.9);
                answers_of(&mut wcache);
                rec.record(
                    "wording check",
                    false,
                    "",
                    "not asked: the settings cannot be read, earlier answers are used",
                );
            } else {
                rec.pop("wording check");
            }
        }
        Ok(cfg) if !cfg.classifier.provider.is_empty() => {
            let cl = cfg.classifier;
            on = true;
            threshold = cl.threshold;
            answers_of(&mut wcache);
            // A defect here costs the step, not the check.
            rec.step("wording check", "asking about new texts\u{2026}");
            CONTAINED.store(true, std::sync::atomic::Ordering::SeqCst);
            let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                (steps.wording)(&issues, &cl, &mut wcache, now, tracker_whole)
            }))
            .unwrap_or_else(|_| Err(crate::classifier::internal_problem()));
            CONTAINED.store(false, std::sync::atomic::Ordering::SeqCst);
            wcache.insert("schema".into(), Value::from(SCHEMA));
            wcache.insert("on".into(), true.into());
            wcache.insert(
                "threshold".into(),
                crate::json::Number::from_f64(cl.threshold).map_or(Value::Null, Value::Number),
            );
            // The answers are asked for again; not worth the run.
            let _ = save_map(&spath("wording.json"), &wcache);
            match asked {
                Ok((asked, left)) => {
                    let judged = answers_of(&mut wcache)
                        .values()
                        .filter(|a| good_answer(Some(a)))
                        .count();
                    let mut detail = format!("texts judged: {judged}, asked today: {asked}");
                    if left > 0 {
                        detail.push_str(&format!(", left for the next run: {left}"));
                    }
                    rec.record("wording check", true, &detail, "");
                }
                Err(e) => rec.fail("wording check", &e),
            }
        }
        Ok(_) => {
            rec.pop("wording check");
            if wcache.get("on").is_some_and(Value::truthy) {
                wcache.insert("on".into(), false.into());
                let _ = save_map(&spath("wording.json"), &wcache);
            }
        }
    }
    let answers = if on {
        answers_of(&mut wcache)
    } else {
        Map::new()
    };
    let wording = Wording {
        on,
        threshold,
        answers: &answers,
    };

    // --- CVE records: what the projects themselves say about versions, for
    // the tracker records that give no range. Asked for every such CVE of
    // the tracker copy, never by what is installed (records.rs). A copy that
    // cannot be read is not an empty copy: until it is fetched again whole,
    // the tracker is judged with what is there, but nothing it found closes
    // and nothing that was closed comes back (a record may have closed it).
    let (mut rcopy, rcopy_read) = match load_json(&spath(RECORDS_FILE), Value::Object(Map::new())) {
        Ok(Value::Object(m)) => (m, true),
        Ok(_) | Err(_) => (Map::new(), false),
    };
    let records_damaged = !rcopy_read || records_of(&rcopy).is_err();
    let records_on = match config(steps) {
        Ok(cfg) => Some(cfg.cve_records),
        // Not asked with settings that cannot be read, earlier copies used.
        Err(_) => None,
    };
    let mut records_partial = false;
    match records_on {
        Some(false) => {
            // Switched off: no records are used, so a damaged copy costs nothing.
            if records_damaged {
                let _ = std::fs::remove_file(spath(RECORDS_FILE));
            }
            rec.pop(RECORDS_ROW);
        }
        Some(true) => {
            if records_damaged {
                rcopy = crate::records::fresh_copy();
            }
            let wanted = crate::records::wanted(&issues);
            let mut get = |url: &str| get_json(url, crate::records::MAX_RECORD_BYTES, HTTP_TIME);
            // records::AT_ONCE requests at a time, each on its own thread
            // (each is its own curl). A thread that cannot be started or
            // that fails is that record's failure, never a crash.
            let mut batch = |urls: &[String]| -> Vec<crate::http::JsonAnswer> {
                std::thread::scope(|s| {
                    let jobs: Vec<_> = urls
                        .iter()
                        .map(|u| {
                            std::thread::Builder::new().spawn_scoped(s, move || {
                                get_json(u, crate::records::MAX_RECORD_BYTES, HTTP_TIME)
                            })
                        })
                        .collect();
                    jobs.into_iter()
                        .map(|j| {
                            j.map_err(|_| ())
                                .and_then(|h| h.join().map_err(|_| ()))
                                .unwrap_or_else(|()| {
                                    Err(SourceError("the request could not be made".into()))
                                })
                        })
                        .collect()
                })
            };
            // No pause: the service allows 25 000 requests a minute (its
            // `ratelimit-policy: 25000;w=60` header), and
            // one request takes about 0.6 s. A 429 still stops the run.
            let mut wait = || {};
            // A long run of requests says so and shows how far it is (a
            // bar redrawn after each request in a terminal, a line every
            // SAVE_EVERY requests otherwise), and what it fetched is saved
            // on the way: stopped by hand or by the unit's time limit, the
            // next run starts past it (save_json writes and renames, so a
            // stop never leaves half a file). A save that fails here is
            // repeated, with its error, after the run.
            let mut drawn = false;
            let mut progress = |p: crate::records::Progress<'_>| match p {
                // On a terminal the step's own line says it, and the bar
                // takes its place: one line, not a line above the bar.
                crate::records::Progress::Planned(n) if n >= LONG_RECORD_RUN => {
                    if !rec.step(RECORDS_ROW, &format!("asking for {n} records\u{2026}")) {
                        rec.log(&format!("  {RECORDS_ROW}: asking for {n} records\u{2026}"));
                    }
                }
                crate::records::Progress::Asked { asked, planned }
                    if planned >= LONG_RECORD_RUN =>
                {
                    if rec.step(RECORDS_ROW, &crate::display::progress_bar(asked, planned)) {
                        drawn = true;
                    } else if asked > 0 && asked.checked_rem(crate::records::SAVE_EVERY) == Some(0)
                    {
                        rec.log(&format!(
                            "  {RECORDS_ROW}: {asked} of {planned} asked\u{2026}"
                        ));
                    }
                }
                crate::records::Progress::Planned(_) | crate::records::Progress::Asked { .. } => {}
                crate::records::Progress::Partial { copy, .. } => {
                    let _ = save_map(&spath(RECORDS_FILE), copy);
                }
            };
            let mut fetch = crate::records::Fetch {
                get: &mut get,
                batch: Some(&mut batch),
                pause: &mut wait,
                progress: &mut progress,
            };
            let (done, err) =
                crate::records::sync(&mut rcopy, &wanted, tracker_whole, now, &mut fetch);
            if drawn {
                rec.end(RECORDS_ROW);
            }
            save_map(&spath(RECORDS_FILE), &rcopy)?;
            let mut detail = format!("records kept: {}, asked today: {}", done.kept, done.asked);
            if done.left > 0 {
                detail.push_str(&format!(", left for the next run: {}", done.left));
            }
            if crate::records::rebuilding(&rcopy) {
                records_partial = true;
                rec.record(
                    RECORDS_ROW,
                    false,
                    "",
                    &format!(
                        "the local copy is being fetched again (it was damaged, or an earlier version made it), until then nothing of the tracker closes ({detail})"
                    ),
                );
            } else {
                match err {
                    None => rec.record(RECORDS_ROW, true, &detail, ""),
                    Some(e) => rec.record(
                        RECORDS_ROW,
                        false,
                        "",
                        &format!("{e}, the records kept are used ({detail})"),
                    ),
                }
            }
        }
        None => {
            records_partial = records_damaged || crate::records::rebuilding(&rcopy);
            rec.record(
                RECORDS_ROW,
                false,
                "",
                if records_partial {
                    "not asked: the settings cannot be read, and the local copy is damaged, nothing of the tracker closes"
                } else {
                    "not asked: the settings cannot be read, the records kept are used"
                },
            );
        }
    }
    let records: Map = if records_on == Some(false) {
        Map::new()
    } else {
        records_of(&rcopy).cloned().unwrap_or_default()
    };

    // --- KEV
    // Three questions apart: is the kept copy whole (its shape), is it
    // fresh (released within 21 days), and did today's download work. A
    // whole copy guards the download against a shrunken catalogue and may
    // raise findings, only a fresh or downloaded one may close or lower.
    let whole_kev = load(&spath("kev.json"), Value::Null)
        .filter(|k| crate::kev::check_shape(k, floor(1000)).is_ok());
    let fresh_kev = whole_kev
        .as_ref()
        .is_some_and(|k| crate::kev::check_copy(k, floor(1000), now).is_ok());
    let mut kev = whole_kev.clone().filter(|_| fresh_kev);
    let previous = whole_kev
        .as_ref()
        .and_then(|k| k.get("entries"))
        .map_or(0, |e| match e {
            Value::Object(m) => m.len(),
            Value::Array(a) => a.len(),
            Value::String(s) => s.chars().count(),
            _ => 0,
        });
    rec.step("KEV", "downloading the list\u{2026}");
    // Asked "changed since the copy?" with the server's own Last-Modified
    // of that copy, never this machine's clock (one running ahead would make
    // the server call a newer catalogue unchanged). Only a copy that passes
    // the checks of a download is asked about.
    let since = kev
        .as_ref()
        .and_then(|k| k.get("last_modified"))
        .and_then(Value::as_str)
        .filter(|s| crate::http::is_http_date_text(s))
        .map(str::to_string);
    let answer = http_get_since(
        KEV_URL,
        30 << 20,
        HTTP_TIME,
        "application/json",
        true,
        since.as_deref(),
    );
    let unchanged = since.is_some() && answer.as_ref().is_ok_and(|r| r.status == 304);
    let fetched = answer.and_then(|r| {
        if unchanged {
            return kev.clone().ok_or_else(|| damaged("KEV"));
        }
        if r.status != 200 {
            return Err(SourceError(format!("KEV answered {}", r.status)));
        }
        let data = crate::json::parse_lossy(&r.data).map_err(|e| match e.kind {
            crate::json::ErrorKind::TooMany => {
                SourceError("the answer is larger than this tool reads".into())
            }
            _ => SourceError(format!("the response is not valid JSON: {}", e.kind_text())),
        })?;
        let mut k = parse_kev(&data, previous, floor(1000), now)?;
        if let Value::Object(m) = &mut k
            && crate::http::is_http_date_text(&r.last_modified)
        {
            m.insert("last_modified".into(), r.last_modified.as_str().into());
        }
        Ok(k)
    });
    match fetched {
        Ok(k) => {
            // A 304 keeps the copy as it is on disk: nothing to write.
            if !unchanged {
                save(&spath("kev.json"), &k)?;
            }
            let released = k
                .get("released")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let n = k
                .get("entries")
                .and_then(Value::as_object)
                .map_or(0, Map::len);
            rec.record(
                "KEV",
                true,
                &format!("released {}, entries: {n}", first(released, 10)),
                "",
            );
            kev = Some(k);
        }
        Err(e) => rec.fail("KEV", &e),
    }
    // KEV good enough to close and lower findings: today's, or a fresh copy.
    let kev_closes = kev.is_some();
    // An old but whole copy still raises: an old KEV is still a KEV.
    let kev_raises = kev.clone().or(whole_kev);

    // --- the name-match scan, every 3 days
    let mut vx = load_name_match();
    if nvd_on == Some(false) {
        // Switched off: no scan, no result, no copy (hundreds of MB). Its
        // findings close with their own reason (findings.rs).
        vx = Map::new();
        for name in [NAME_MATCH_FILE, NVD_KEPT] {
            match std::fs::remove_file(spath(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    rec.log(&format!(
                        "  {name} in the state directory could not be removed"
                    ));
                }
                _ => {}
            }
        }
        if crate::namematch::remove_copy(&cpath("nvd"), crate::time::civil_year(now)) {
            rec.log("  the NVD copy could not be removed completely (cache directory, folder nvd)");
        }
        rec.pop(NAME_MATCH_ROW);
        rec.pop(NVD_ROW);
        if args.name_match == NameMatchMode::Now {
            rec.log("  name match: not run, the NVD is switched off in the settings");
        }
    }
    let nvd_scan_allowed = nvd_on == Some(true);
    let ran = vx.get("ran").and_then(Value::as_str).and_then(parse_iso);
    let would_be_due = args.name_match == NameMatchMode::Now
        || (args.name_match == NameMatchMode::Auto
            && (crate::namematch::needs_whole_download(&cpath("nvd"))
                || ran.is_none_or(|r| {
                    now.0.saturating_sub(r.0).div_euclid(DAY_MICROS) >= NAME_MATCH_EVERY_DAYS
                    // dated ahead (the clock went back): due now, not when
                    // the clock catches up
                    || r.0 > now.0.saturating_add(DAY_MICROS)
                })));
    let vx_due = nvd_scan_allowed && would_be_due;
    let resolved = installed
        .as_ref()
        .map(|i| i.resolved.clone())
        .filter(|r| !r.is_empty());
    if let (true, Some(resolved)) = (vx_due, resolved.as_ref()) {
        // The size only before the first whole download, later the line
        // only says the scan is on. On a terminal it is drawn in place in
        // the columns of the rows, and the row replaces it.
        let first_time = crate::namematch::never_downloaded(&cpath("nvd"));
        let what = if first_time {
            "running, the first time it downloads the whole NVD, a few hundred MB\u{2026}"
        } else {
            "running\u{2026}"
        };
        let starting = if first_time {
            "starting, a few hundred MB to download\u{2026}"
        } else {
            "starting\u{2026}"
        };
        if !rec.step(NAME_MATCH_ROW, starting) {
            rec.log(&format!("  {NAME_MATCH_ROW}: {what}"));
        }
        let scanned = (steps.name_match)(
            resolved,
            kev.as_ref().unwrap_or(&Value::Null),
            &mut |stage: &str| {
                // A stage with its own progress bar (the years) has no room
                // left on the line for the size: "starting" said it.
                let text = if first_time && !stage.contains('[') {
                    format!("{stage}, a few hundred MB in all\u{2026}")
                } else {
                    format!("{stage}\u{2026}")
                };
                rec.step(NAME_MATCH_ROW, &text);
            },
        );
        rec.end(NAME_MATCH_ROW);
        match scanned {
            Ok(v) => {
                save(&spath(NAME_MATCH_FILE), &v)?;
                vx = as_map(v);
                let ran = str_of(&vx, "ran").to_string();
                let hits = vx
                    .get("hits")
                    .and_then(Value::as_array)
                    .map_or(0, <[Value]>::len);
                // The scan says when its regular full NVD download is
                // unfinished.
                let pending = if vx.get("nvd").and_then(|n| n.get("refresh")).is_some() {
                    ", the full NVD download is not finished yet"
                } else {
                    ""
                };
                rec.record(
                    NAME_MATCH_ROW,
                    true,
                    &format!(
                        "last run {}, name matches: {hits}{pending}",
                        first(&ran, 10)
                    ),
                    "",
                );
            }
            Err(e) => rec.fail(NAME_MATCH_ROW, &e),
        }
    } else if nvd_on.is_none() && would_be_due {
        // Settings that cannot be read: not even `--name-match now` makes it
        // download (the user may have just switched it off), the last result
        // is used and nothing closes for it. Said only when it was due, so
        // the row is not left saying so for days after the settings mend.
        let what = if ran.is_some() {
            format!("{NOT_RUN_SETTINGS}, the last result is used")
        } else {
            NOT_RUN_SETTINGS.to_string()
        };
        rec.record(NAME_MATCH_ROW, false, "", &what);
    } else if nvd_scan_allowed && !rec.has(NAME_MATCH_ROW) {
        rec.record(NAME_MATCH_ROW, false, "", "waiting for its first run");
    } else if nvd_scan_allowed
        && rec
            .status
            .get("sources")
            .and_then(|s| s.get(NAME_MATCH_ROW))
            .and_then(|r| r.get("error"))
            .and_then(Value::as_str)
            .is_some_and(|e| e.starts_with(NOT_RUN_SETTINGS))
    {
        // The settings mended before the scan is due again: the row says
        // what the last result is, not that the settings are broken.
        match vx.get("ran").and_then(Value::as_str) {
            Some(r) => {
                let hits = vx
                    .get("hits")
                    .and_then(Value::as_array)
                    .map_or(0, <[Value]>::len);
                rec.record(
                    NAME_MATCH_ROW,
                    true,
                    &format!("last run {}, name matches: {hits}", first(r, 10)),
                    "",
                );
            }
            None => rec.record(NAME_MATCH_ROW, false, "", "waiting for its first run"),
        }
    }

    // --- EPSS, for the CVEs we could possibly care about
    let mut epss =
        load(&spath("epss.json"), Value::Null).filter(|e| crate::epss::check_copy(e, now).is_ok());
    let mut wanted: HashSet<String> = HashSet::new();
    for it in issues.values() {
        let sugs = it
            .get("sug")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("the tracker"))?;
        for s in sugs {
            let cve = s
                .get("cve")
                .and_then(Value::as_str)
                .ok_or_else(|| damaged("the tracker"))?;
            wanted.insert(cve.to_string());
        }
    }
    // KEV's CVEs too, which covers every name match that can count (one
    // counts only with a KEV entry): what is wanted never depends on what is
    // installed, so neither does whether the scores are downloaded again.
    if let Some(entries) = kev_raises
        .as_ref()
        .and_then(|k| k.get("entries"))
        .and_then(Value::as_object)
    {
        wanted.extend(entries.iter().map(|(c, _)| c.to_string()));
    }
    rec.step("EPSS", "downloading the scores\u{2026}");
    // The scores move to a file named by its day: when the redirect still
    // leads to the file of the copy, and the copy was made for every CVE
    // wanted now, the copy is today's (a HEAD instead of 3 MB).
    let same_file = epss.as_ref().and_then(|e| {
        let source = e.get("source").and_then(Value::as_str)?;
        let asked: HashSet<&str> = e
            .get("asked")
            .and_then(Value::as_array)?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        if !wanted.iter().all(|c| asked.contains(c.as_str())) {
            return None;
        }
        let head = http_get(EPSS_URL, 0, HTTP_TIME, "*/*", false).ok()?;
        (head.status == 200 && head.url != EPSS_URL && head.url == source).then(|| e.clone())
    });
    let kept = same_file.is_some();
    let fetched = match same_file {
        Some(e) => Ok(e),
        None => http_get(EPSS_URL, 40 << 20, HTTP_TIME, "*/*", true).and_then(|r| {
            if r.status != 200 {
                return Err(SourceError(format!("EPSS answered {}", r.status)));
            }
            let csv = gunzip(&r.data, EPSS_MAX_UNPACKED)?;
            let mut e = parse_epss(&csv, &wanted, floor(100_000), now)?;
            if let Value::Object(m) = &mut e {
                let mut asked: Vec<&String> = wanted.iter().collect();
                asked.sort();
                m.insert("source".into(), r.url.as_str().into());
                m.insert(
                    "asked".into(),
                    Value::Array(asked.into_iter().map(|c| Value::from(c.as_str())).collect()),
                );
            }
            Ok(e)
        }),
    };
    match fetched {
        Ok(e) => {
            // The copy of the same day's file is on disk as it is.
            if !kept {
                save(&spath("epss.json"), &e)?;
            }
            let date = e
                .get("score_date")
                .and_then(Value::as_str)
                .unwrap_or_default();
            rec.record(
                "EPSS",
                true,
                &format!("scores from {}", first(date, 10)),
                "",
            );
            epss = Some(e);
        }
        Err(e) => rec.fail("EPSS", &e),
    }

    // --- channel package index
    // The entries (which release is each label's newest and its release N
    // days old), small; the indexes themselves are files of the store.
    let loaded = load(&cpath("pkgindex.json"), Value::Object(Map::new()));
    // A copy that cannot be read is not an empty copy: it names nothing
    // this run can see, so no file of the store is removed this run.
    let mut copies_read = matches!(loaded, Some(Value::Object(_)));
    let mut index = as_map(loaded.unwrap_or(Value::Null));
    let old_fields = drop_old_index_fields(&mut index);
    let mut store = Store::open(store_dir(&cache_dir()));
    // Set once every copy was saved: only then are files no entry and no
    // pin names removed.
    let mut sweep = false;
    let mut index_notes: Vec<String> = Vec::new();
    let hot = match load_json(&spath("findings.json"), Value::Object(Map::new())) {
        Ok(peek) => {
            let mut hot = false;
            if let Some(fs) = peek.get("findings") {
                for f in fs
                    .as_object()
                    .ok_or_else(|| damaged("the findings history"))?
                    .values()
                {
                    let f = f
                        .as_object()
                        .ok_or_else(|| damaged("the findings history"))?;
                    let open = f
                        .get("state")
                        .ok_or_else(|| damaged("the findings history"))?
                        .as_str()
                        == Some("open");
                    let level = f.get("level").and_then(Value::as_str).map_or(-1, rank);
                    hot |= open && level >= rank("high");
                }
            }
            hot
        }
        Err(_) => false,
    };
    let mut channels = Map::new();
    let mut save_failed: Option<SourceError> = None;
    // The releases N days old (delayed.rs): read with the index, its own
    // row, never a reason for an incomplete check. None: the settings could
    // not be read, the row stays as it was.
    let mut delay_days: Option<Option<u16>> = None;
    let mut delayed_outcome: Option<Result<String, SourceError>> = None;
    // The pinned releases (pins.rs): the same, and only while a lock is
    // configured. None: the settings could not be read, as it was.
    let loaded = load(&cpath(PINS_FILE), Value::Object(Map::new()));
    copies_read &= matches!(loaded, Some(Value::Object(_)));
    let mut pin_cache = as_map(loaded.unwrap_or(Value::Null));
    // An older version kept the pins' indexes here.
    pin_cache.remove("releases");
    let mut pin_labels: Option<Vec<String>> = None;
    let mut lock_file = String::new();
    let mut pin_outcome: Option<Result<String, SourceError>> = None;
    let mut strict = false;
    let synced = config(steps)
        .and_then(|cfg| {
            delay_days = Some(cfg.update_delay_days);
            strict = cfg.strict_privacy;
            // Without a lock file there are no pins, whatever the inputs say.
            pin_labels = Some(if cfg.lock_file.is_empty() {
                Vec::new()
            } else {
                cfg.lock_inputs.iter().map(|(l, _)| l.clone()).collect()
            });
            lock_file.clone_from(&cfg.lock_file);
            channels_info(&cfg, None, detect_channel)
        })
        .and_then(|(ch, note)| {
            channels = ch.clone();
            let mut head = |url: &str| http_get(url, 0, HTTP_TIME, "*/*", false);
            let mut get =
                |url: &str| http_get(url, 60 << 20, Duration::from_secs(300), "*/*", true);
            let mut unpacker = unpack;
            let mut net = Net {
                head: &mut head,
                get: &mut get,
                unpack: &mut unpacker,
                now,
                min_names: floor(50_000),
            };
            rec.step("channel index", "reading the package lists\u{2026}");
            let (changed, notes, result) = sync_index(&mut index, &mut store, &ch, &mut net);
            index_notes = notes;
            let labels: Vec<(String, String)> = ch
                .iter()
                .filter_map(|(l, c)| {
                    let name = c
                        .get("channel")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())?;
                    Some((l.to_string(), name.to_string()))
                })
                .collect();
            let days = delay_days.flatten();
            let mut list_get = |url: &str| {
                http_get(
                    url,
                    LIST_BYTES,
                    Duration::from_secs(LIST_SECONDS),
                    "*/*",
                    true,
                )
            };
            // While something critical or high is open the release of the
            // update wait is the exact one, downloaded if need be. Not with
            // strict privacy: the downloads must not tell that something
            // serious is open, so the choice there follows the channels only.
            let (dchanged, dresult) = sync_all_delayed(
                &mut index,
                &mut store,
                &labels,
                days,
                hot && !strict,
                &mut net,
                &mut list_get,
            );
            if let Some(d) = days {
                delayed_outcome = Some(dresult.map(|()| delayed_detail(&index, &labels, d)));
            }
            let wanted: Vec<Pin> = pin_labels
                .iter()
                .flatten()
                .map(|l| {
                    let e = ch.get(l);
                    let field = |k: &str| {
                        e.and_then(|e| e.get(k))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    };
                    Pin {
                        label: l.clone(),
                        channel: field("channel"),
                        rev: field("rev").unwrap_or_default(),
                    }
                })
                .collect();
            let mut pins_saved = true;
            if !wanted.is_empty() {
                let (pchanged, mut presult) = {
                    let configured: Vec<String> = labels.iter().map(|(_, c)| c.clone()).collect();
                    sync_pins(
                        &index,
                        &mut store,
                        &mut pin_cache,
                        &wanted,
                        &configured,
                        strict,
                        &mut net,
                        &mut list_get,
                    )
                };
                if pchanged && let Err(e) = save_map(&cpath(PINS_FILE), &pin_cache) {
                    // The file on disk still names the pins' releases.
                    pins_saved = false;
                    presult = Err(e);
                }
                pin_outcome = Some(presult);
            }
            // A copy that cannot be written ends the run, not only this source.
            if (changed || dchanged || old_fields)
                && let Err(e) = save_map(&cpath("pkgindex.json"), &index)
            {
                save_failed = Some(e.clone());
                return Err(e);
            }
            // So does a release's file: else it is downloaded at every tick.
            if let Some(e) = store.write_failed.clone() {
                save_failed = Some(e.clone());
                return Err(e);
            }
            sweep = pins_saved;
            // A copy used without an answer is said also when another
            // channel failed.
            result.map_err(|e| match index_notes.is_empty() {
                true => e,
                false => SourceError(format!("{}; {}", e.0, index_notes.join("; "))),
            })?;
            let mut rows = Vec::new();
            let view = Index {
                meta: &index,
                store: &store,
            };
            for lbl in index_labels(&view) {
                let release = index.get(lbl).and_then(|c| c.get("release"));
                let shown = match release {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Null) => "None".into(),
                    Some(v) => crate::json::dump(v, crate::json::PYTHON_DEFAULT),
                    None => return Err(damaged("the package index")),
                };
                rows.push(format!("{lbl}: {shown}"));
            }
            let mut detail = rows.join(", ");
            if !note.is_empty() {
                detail.push_str(&format!(" ({note})"));
            }
            for n in &index_notes {
                detail.push_str(&format!("; {n}"));
            }
            Ok(detail)
        });
    if let Some(e) = save_failed {
        return Err(e);
    }
    match synced {
        Ok(detail) => rec.record("channel index", true, &detail, ""),
        Err(e) => rec.fail("channel index", &e),
    }
    match (delay_days, delayed_outcome) {
        (Some(None), _) => rec.pop(DELAY_ROW),
        (_, Some(Ok(detail))) => rec.record(DELAY_ROW, true, &detail, ""),
        (_, Some(Err(e))) => rec.fail(DELAY_ROW, &e),
        // The settings or the channels could not be read: as it was.
        _ => {}
    }
    // Pins are used only when this run read them: a copy of an earlier run
    // may name a lock that has moved since.
    let pins_read = pin_outcome.is_some();
    match (&pin_labels, pin_outcome) {
        (Some(l), _) if l.is_empty() => {
            rec.pop(PINS_ROW);
            let _ = std::fs::remove_file(cpath(PINS_FILE));
            pin_cache = Map::new();
        }
        (_, Some(Ok(detail))) => rec.record(PINS_ROW, true, &detail, ""),
        (_, Some(Err(e))) => rec.fail(PINS_ROW, &e),
        _ => {}
    }
    // Every release an entry or a pin names is known to the store (read
    // only when the matching asks for it), and once this run's copies are
    // saved, the files of the others are removed. When the sync stopped
    // early (settings or channels that cannot be read) nothing is removed:
    // the copies on disk still name what they named.
    let mut named: BTreeSet<String> = releases_named(&index).into_iter().collect();
    named.extend(pin_releases(&pin_cache));
    // And what each label had as its newest, while its update wait is on:
    // the wait takes it when it turns N days old (delayed.rs).
    named.extend(crate::index::wait_pool(&index));
    for r in &named {
        store.want(r);
    }
    if sweep && copies_read {
        for e in store.remove_unused(&named) {
            rec.log(&format!(
                "  a package index that is no longer used could not be removed: {e}"
            ));
        }
    }
    let index_view = Index {
        meta: &index,
        store: &store,
    };
    // The releases of each label side by side, for the report's table
    // (report.rs): only when the index was read in this run, so the table
    // never mixes runs.
    if rec.ok("channel index") {
        let table = release_table(&index_view, &pin_cache, delay_days.flatten(), pins_read);
        rec.status.insert("releases".into(), Value::Object(table));
    } else {
        rec.status.remove("releases");
    }
    let lock_newer = !lock_file.is_empty() && lock_newer_than_system(&lock_file);

    // --- kernel records
    let mut kcache =
        as_map(load(&spath("kernel.json"), Value::Object(Map::new())).unwrap_or(Value::Null));
    let mut kwanted: Vec<String> = Vec::new();
    if let (Some(kev), Some(_)) = (
        kev_raises.as_ref().filter(|k| k.truthy()),
        resolved.as_ref(),
    ) {
        let entries = kev
            .get("entries")
            .and_then(Value::as_object)
            .ok_or_else(|| damaged("KEV"))?;
        for (cve, e) in entries.iter() {
            let product = e
                .get("product")
                .and_then(Value::as_str)
                .ok_or_else(|| damaged("KEV"))?;
            let vendor = e.get("vendor").and_then(Value::as_str);
            if product.to_lowercase().contains("kernel")
                && matches!(vendor, Some("Linux" | "Android"))
            {
                kwanted.push(cve.to_string());
            }
        }
        rec.step("kernel", "reading the kernel records\u{2026}");
        let pause = &mut *steps.pause;
        let mut get = |url: &str| get_json(url, 2 << 20, HTTP_TIME);
        let mut wait = || {
            if !fixtures() {
                pause(KERNEL_PACE);
            }
        };
        let mut progress = |done: usize, total: usize| {
            rec.step(
                "kernel",
                &format!(
                    "reading records {}",
                    crate::display::progress_bar(done, total)
                ),
            );
        };
        let mut fetch = Fetch {
            get: &mut get,
            pause: &mut wait,
            progress: &mut progress,
        };
        let synced = sync_kernel(kev, &mut kcache, now, &mut fetch);
        kcache.insert("schema".into(), Value::from(SCHEMA));
        save_map(&spath("kernel.json"), &kcache)?;
        match synced {
            Ok(synced) => {
                let mut detail = format!("KEV entries about the kernel: {}", synced.wanted.len());
                if synced.kept > 0 {
                    detail.push_str(&format!(
                        ", {} of them could not be read again now, the copies read before are used (up to 90 days old)",
                        synced.kept
                    ));
                }
                rec.record("kernel", true, &detail, "");
                kwanted = synced.wanted;
            }
            Err(e) => rec.fail("kernel", &e),
        }
    } else {
        rec.record(
            "kernel",
            false,
            "",
            "cannot check kernel records without KEV and system data",
        );
    }

    // --- matching. Valid cached copies stand in for failed downloads.
    let mut store: Option<Map> = None;
    if let Some(found) = installed.as_ref() {
        // A missing enrichment cannot veto independent positive evidence.
        // Keep the distinction between missing and a successful empty lookup
        // for decisions that would retire or downgrade a previous finding.
        let has_kev = kev_closes;
        let has_epss = epss.is_some();
        let empty = |field: &str| {
            let mut data = Map::new();
            data.insert(field.into(), Value::Object(Map::new()));
            Value::Object(data)
        };
        let no_kev = empty("entries");
        let no_epss = empty("scores");
        let catalogue = kev.as_ref().unwrap_or(&Value::Null);
        let kev = kev_raises.as_ref().unwrap_or(&no_kev);
        let epss = epss.as_ref().unwrap_or(&no_epss);
        let inv = &found.inv;
        if index_labels(&index_view).is_empty() {
            rec.record(
                "name check",
                false,
                "",
                "no package index, package names are guessed",
            );
        } else {
            // Canary: if these do not resolve, the matcher is broken and a
            // clean result would be a lie.
            let mut missing = Vec::new();
            for a in CANARY_ATTRS {
                let (pnames, known) = attr_pnames(a, &index_view)?;
                if !(known && pnames.iter().any(|p| inv.contains_key(p))) {
                    missing.push(a);
                }
            }
            if missing.is_empty() {
                rec.record("name check", true, "test packages were found", "");
            } else {
                rec.record(
                    "name check",
                    false,
                    "",
                    &format!(
                        "test packages were not found in the system: {}",
                        missing.join(", ")
                    ),
                );
            }
        }
        let mut st = match load_json(&spath("findings.json"), Value::Object(Map::new())) {
            Ok(v) => as_map(v),
            Err(e) => {
                return Err(SourceError(format!(
                    "the findings history is damaged, leaving it alone: {e}"
                )));
            }
        };
        reword_old_events(&mut st);
        let old = match st.get("findings") {
            None => Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => return Err(damaged("the findings history")),
        };
        let nvd = if nvd_on == Some(false) {
            rec.pop(NVD_ROW);
            NvdRecords::new()
        } else {
            nvd_for(&issues, kev, catalogue, now, rec)
        };
        let mut cands = Cands::default();
        let mut notes = Map::new();
        let mut can_resolve = CanResolve::new();
        let mut judged = BTreeSet::new();
        let mut judged_pairs = BTreeSet::new();
        let mut closed_by_record = BTreeSet::new();
        // A partial rebuild can be read intact on the next run. Until the
        // walk finishes its silence cannot close an existing finding.
        let tracker_trust = rec.ok("nixpkgs tracker") && !issues.is_empty() && !records_partial;
        if !issues.is_empty() {
            let (mut t, tn) = match_tracker(
                &issues,
                inv,
                &index_view,
                kev,
                epss,
                &wording,
                &records,
                &nvd,
                &Pins {
                    views: if pins_read {
                        pin_views(index_view.store, &pin_cache)
                    } else {
                        Vec::new()
                    },
                    lock_newer,
                },
                epss_threshold,
                &crate::matching::Fallback {
                    old: &old,
                    kev_missing: !has_kev,
                    epss_missing: !has_epss,
                },
            )?;
            let mut held = BTreeSet::new();
            if records_partial {
                // Some records are missing: a finding closed earlier may have
                // been closed by one of them, so a candidate with an unknown
                // version does not reopen it now. Its pairs stay covered, so
                // no name match stands in for it.
                let reopens_unknown = |key: &str| {
                    old.get(key)
                        .and_then(|f| f.get("state"))
                        .and_then(Value::as_str)
                        == Some("resolved")
                        && t.get(key).is_some_and(|c| {
                            // "nvd-range" too: the NVD only raises what the
                            // missing record might have closed.
                            c.data
                                .get("confidence")
                                .and_then(Value::as_str)
                                .is_some_and(|c| c == "version-unknown" || c == "nvd-range")
                        })
                };
                for (key, c) in t.iter() {
                    if reopens_unknown(key) {
                        let pname = str_of(&c.data, "pname").to_string();
                        for cv in c
                            .data
                            .get("cves")
                            .and_then(Value::as_array)
                            .unwrap_or_default()
                        {
                            if let Some(id) = cv.get("id").and_then(Value::as_str) {
                                held.insert((id.to_string(), pname.clone()));
                            }
                        }
                    }
                }
                let drop: BTreeSet<String> = t
                    .iter()
                    .filter(|(k, _)| reopens_unknown(k))
                    .map(|(k, _)| k.to_string())
                    .collect();
                t = t.without(|key| drop.contains(key));
            }
            cands.extend(t);
            notes.insert(
                "attrs".into(),
                Value::from(vec![
                    Value::from(i64::try_from(tn.total_attrs).unwrap_or(i64::MAX)),
                    Value::from(i64::try_from(tn.unresolved).unwrap_or(i64::MAX)),
                ]),
            );
            judged = tn.judged;
            judged_pairs = tn.judged_pairs;
            judged_pairs.extend(held);
            closed_by_record = tn.closed_by_record;
        }
        can_resolve.insert(
            "tracker".into(),
            tracker_trust && rec.ok("name check") && rec.ok("channel index"),
        );
        let kvalue = Value::Object(kcache.clone());
        let (mut k, legacy) = match_kernel(kev, &kvalue, &kvers, &kwanted, &old, now)?;
        // The kernels of the newest release and the release N days old,
        // only while the update wait is on (delayed.rs).
        kernel_releases(&mut k, &kvalue, &kvers, &index_view);
        cands.extend(k);
        can_resolve.insert("kernel".into(), has_kev && rec.ok("kernel"));
        notes.insert(
            "kernel_legacy".into(),
            Value::from(i64::try_from(legacy).unwrap_or(i64::MAX)),
        );
        let mut covered_pairs: HashSet<(String, String)> = HashSet::new();
        let mut covered: HashSet<String> = judged.iter().cloned().collect();
        let cover =
            |cands: &Cands, pairs: &mut HashSet<(String, String)>, ids: &mut HashSet<String>| {
                for (_, c) in cands.iter() {
                    let pname = str_of(&c.data, "pname").to_string();
                    for cv in c
                        .data
                        .get("cves")
                        .and_then(Value::as_array)
                        .unwrap_or_default()
                    {
                        let id = cv
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        pairs.insert((id.clone(), pname.clone()));
                        ids.insert(id);
                    }
                }
            };
        let mut no_ids = HashSet::new();
        cover(&cands, &mut covered_pairs, &mut no_ids);
        // Every pair the tracker judged is its answer, "not affected" (by its
        // own ranges or by the CVE record) included: a name match, which
        // knows no versions, must not stand in for it once the installed
        // version is past the fix.
        covered_pairs.extend(judged_pairs.iter().cloned());
        let (v, dropped) = match_name_matches(&vx, inv, kev, &covered_pairs)?;
        cands.extend(v);
        let ran = vx.get("ran").is_some_and(Value::truthy);
        // Switched off is the one closing without a look: the user chose it,
        // and the findings say so (findings.rs CLOSED_SWITCHED_OFF).
        can_resolve.insert(
            "name-match".into(),
            nvd_on == Some(false)
                || (has_kev
                    && vx.contains_key("hits")
                    && !vx.get("hits").is_some_and(Value::is_null)
                    && ran),
        );
        if nvd_on == Some(false) {
            notes.insert("nvd_off".into(), true.into());
        }
        cands.extend(match_insecure(&index_view, inv, &old)?);
        can_resolve.insert(
            "nixpkgs-insecure".into(),
            rec.ok("channel index") && rec.ok("name check"),
        );
        notes.insert(
            "name_match_dropped".into(),
            Value::from(i64::try_from(dropped).unwrap_or(i64::MAX)),
        );
        // A CVE the tracker has mapped to an installed package is the
        // tracker's to judge, including when its answer is "not affected".
        let mut no_pairs = HashSet::new();
        cover(&cands, &mut no_pairs, &mut covered);
        // Without a trustworthy tracker copy, only an exact match with
        // positive range evidence may create a new family finding.
        let families = match_families(
            kev,
            inv,
            &covered,
            &covered_pairs,
            &old,
            &index_view,
            &nvd,
            tracker_trust,
            now,
        )?;
        // A confirmed exact match supersedes just its own name-only lead.
        let superseded: HashSet<_> = families
            .iter()
            .filter_map(|(key, c)| {
                let id = key.strip_prefix("K:")?;
                (str_of(&c.data, "confidence") == "nvd-range")
                    .then(|| format!("V:{id}:{}", str_of(&c.data, "pname")))
            })
            .collect();
        cands = cands.without(|key| superseded.contains(key));
        cands.extend(families);
        can_resolve.insert("kev-family".into(), has_kev && tracker_trust);
        // Without a fresh KEV a kernel, family or name-match candidate made
        // from an old copy (or from data read only with a fresh one, the NVD
        // ranges of KEV's CVEs) must not lower the open finding of its key:
        // it is kept as it was until KEV can be had. Tracker candidates carry
        // what is missing over per CVE instead (`matching::Fallback`).
        let held: BTreeSet<String> = if has_kev {
            BTreeSet::new()
        } else {
            cands
                .iter()
                .filter(|(key, _)| !key.starts_with("T:"))
                .filter_map(|(key, c)| {
                    let f = old.get(key)?.as_object()?;
                    (str_of(f, "state") == "open"
                        && rank(str_of(&c.data, "level")) < rank(str_of(f, "level")))
                    .then(|| key.to_string())
                })
                .collect()
        };
        let mut roots: Vec<String> = found.resolved.keys().cloned().collect();
        roots.sort();
        let mut seen = Seen::from_env();
        let switched_off: BTreeSet<String> = if nvd_on == Some(false) {
            BTreeSet::from(["name-match".to_string()])
        } else {
            BTreeSet::new()
        };
        merge_findings(
            &mut st,
            &cands,
            &can_resolve,
            &held,
            &now_s,
            inv,
            &found.tops,
            &roots,
            &mut seen,
            &closed_by_record,
            &switched_off,
            // After a system update every finding asks nix-store again
            // which programs use it: half a minute with no row to show.
            &mut |done, total| {
                let bar = crate::display::progress_bar(done, total);
                rec.step(USERS_STEP, &format!("{bar} findings"));
            },
        )?;
        seen.save_kept();
        rec.end(USERS_STEP);
        save_map(&spath("findings.json"), &st)?;
        rec.status.insert("notes".into(), Value::Object(notes));
        // What the levels were judged by, for the cards and the report.
        rec.status.insert(
            "epss_threshold".into(),
            crate::json::Number::from_f64(epss_threshold).map_or(Value::Null, Value::Number),
        );
        let kmap: Map = {
            let mut m = Map::new();
            for (r, v) in &kvers {
                m.insert(r.clone(), v.as_str().into());
            }
            m
        };
        rec.status.insert("kernel".into(), Value::Object(kmap));
        if !channels.is_empty() {
            rec.status
                .insert("pins".into(), Value::Object(channels.clone()));
        }
        store = Some(st);
    } else {
        rec.log("  matching skipped: no package list");
    }

    // The name match runs every few days, so one failed run does not make a
    // check incomplete. A kept result older than two of its intervals does:
    // the scan has failed for days, and its findings are as old as that.
    // `--name-match skip` leaves it out on purpose.
    let name_match_fresh = args.name_match == NameMatchMode::Skip
        || nvd_on == Some(false)
        || vx
            .get("ran")
            .and_then(Value::as_str)
            .and_then(parse_iso)
            .is_some_and(|r| {
                // A run dated more than a day ahead (the clock went back) is
                // not taken as fresh for ever.
                r.0 <= now.0.saturating_add(DAY_MICROS)
                    && now.0.saturating_sub(r.0).div_euclid(DAY_MICROS)
                        < NAME_MATCH_EVERY_DAYS.saturating_mul(2)
            });
    let sources_ok = CRITICAL_SOURCES
        .iter()
        .all(|n| rec.ok(n) || (tracker_pending && *n == "nixpkgs tracker"))
        && !rec.has("settings");
    // A source that failed, as opposed to a check still catching up (the
    // first tracker window, a records copy being rebuilt, the first NVD
    // download or one for a new reduction): only failures make the retries wait longer. A name match
    // too old with a whole NVD copy at hand is a scan that keeps failing
    // (the NVD down, packages without a derivation file here), not the first
    // download: retried at every tick, it asked every other source again
    // every three hours.
    let nvd_catching_up = name_match_fresh || crate::namematch::needs_whole_download(&cpath("nvd"));
    rec.status.insert(
        "sources_failed".into(),
        Value::Bool(!sources_ok || !nvd_catching_up),
    );
    let full = sources_ok && !tracker_pending && !records_partial && name_match_fresh;
    if full {
        rec.status
            .insert("last_success".into(), now_s.as_str().into());
    }
    if crate::state::is_service() {
        // Users' own units tell them (`seqnix deliver`).
        return Ok(());
    }
    if store.is_none() {
        store = load(&spath("findings.json"), Value::Object(Map::new())).map(as_map);
    }
    let mut ignores = ignores.clone();
    if let (Some(st), Ok(cfg)) = (store.as_ref(), config(steps)) {
        crate::config::add_machine_ignores(&mut ignores, st, &cfg);
    }
    if let Some(mut st) = store
        && deliver(&mut st, &ignores, rec.status, now, steps.notify)?
    {
        save_map(&spath("findings.json"), &st)?;
    }
    Ok(())
}

/// `wording_answers`: the stored answers, made an object if they are not.
fn answers_of(cache: &mut Map) -> Map {
    object_at(cache, "answers").cloned().unwrap_or_default()
}

/// The releases of each label side by side, for the report's table: the
/// channel, its newest release, the release the update wait lands on
/// (`days`, when it is on) and the release the lock pins (when pins were
/// read in this run). Names only, cleaned: the table repeats what the rows
/// `channel index`, `delayed releases` and `pinned releases` say, in
/// columns.
fn release_table(index: &Index, pins: &Map, days: Option<u16>, pins_read: bool) -> Map {
    let text = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .map(|s| clean(s, 80))
            .unwrap_or_default()
    };
    let pin_labels = pins
        .get("labels")
        .and_then(Value::as_object)
        .filter(|_| pins_read);
    let mut labels: Vec<String> = index_labels(index)
        .into_iter()
        .map(str::to_string)
        .collect();
    for (l, _) in pin_labels.into_iter().flat_map(|m| m.iter()) {
        if !labels.iter().any(|x| x == l) {
            labels.push(l.to_string());
        }
    }
    let mut out = Map::new();
    for label in labels {
        let ch = index.entry(&label);
        let mut row = Map::new();
        row.insert(
            "channel".into(),
            text(ch.and_then(|c| c.get("channel"))).into(),
        );
        row.insert(
            "newest".into(),
            text(ch.and_then(|c| c.get("release"))).into(),
        );
        if let Some(d) = days {
            let lag = ch.and_then(|c| c.get("delayed"));
            let release = text(lag.and_then(|l| l.get("release")));
            let none = lag.is_some_and(|l| l.get("none").is_some_and(Value::truthy));
            row.insert("days".into(), Value::from(i64::from(d)));
            row.insert(
                "lagged".into(),
                if !release.is_empty() {
                    release.into()
                } else if none {
                    "none old enough".into()
                } else if ch.is_some() {
                    "not known".into()
                } else {
                    "".into()
                },
            );
        }
        if let Some(p) = pin_labels.and_then(|m| m.get(&label)) {
            let release = text(p.get("release"));
            row.insert(
                "pinned".into(),
                if !release.is_empty() {
                    release.into()
                } else if p.get("missing").is_some_and(Value::truthy) {
                    "not a release of these channels".into()
                } else if p.get("private").is_some_and(Value::truthy) {
                    "not looked at (strict privacy)".into()
                } else {
                    "could not look".into()
                },
            );
        }
        out.insert(clean(&label, 40), Value::Object(row));
    }
    out
}

#[cfg(test)]
mod old_words {
    use super::old_level_event;

    #[test]
    fn only_the_tools_own_level_events_change() {
        let arrow = "\u{2192}";
        for (old, new) in [
            ("found, level: watch", Some("found, level: medium")),
            ("found, level: info", Some("found, level: low")),
            ("found, level: high", None),
            ("found, level: medium", None),
            ("found, level: watch ", None),
            ("found, level: watchdog", None),
            ("Found, level: watch", None),
            ("found again", None),
            ("the watch level", None),
            ("", None),
        ] {
            assert_eq!(old_level_event(old).as_deref(), new, "{old}");
        }
        for (old, new) in [
            (
                "level raised: info X watch",
                Some("level raised: low X medium"),
            ),
            (
                "level raised: watch X critical",
                Some("level raised: medium X critical"),
            ),
            (
                "level lowered: high X watch",
                Some("level lowered: high X medium"),
            ),
            ("level raised: ? X info", Some("level set: low")),
            ("level raised: ? X high", Some("level set: high")),
            ("level lowered: ? X medium", Some("level set: medium")),
            ("level raised: ? X critical", Some("level set: critical")),
            ("level raised: ? X ?", None),
            ("level raised: ? X urgent", None),
            ("level raised: ? X high X low", None),
            ("level set: high", None),
            ("level raised: high X critical", None),
            ("level raised: low X medium", None),
            ("level raised: watch X urgent", None),
            ("level raised: odd X watch", None),
            ("level moved: info X watch", None),
            ("level raised: info X watch X high", None),
        ] {
            let (old, new) = (old.replace('X', arrow), new.map(|n| n.replace('X', arrow)));
            assert_eq!(old_level_event(&old), new, "{old}");
        }
    }
}

#[cfg(test)]
mod retries {
    use super::{HOUR_MICROS, INCOMPLETE_RUNS, due, retry_wait_hours};
    use crate::json::{Map, Value};
    use crate::time::Timestamp;

    fn status(last_success_h: Option<i64>, last_attempt_h: i64, runs: Option<i64>) -> Map {
        let iso = |h: i64| Timestamp(h.saturating_mul(HOUR_MICROS)).iso();
        let mut s = Map::new();
        s.insert("last_attempt".into(), iso(last_attempt_h).into());
        if let Some(h) = last_success_h {
            s.insert("last_success".into(), iso(h).into());
        }
        if let Some(n) = runs {
            s.insert(INCOMPLETE_RUNS.into(), Value::from(n));
        }
        s
    }

    #[test]
    fn retries_wait_longer_each_time_up_to_a_day() {
        let waits: Vec<i64> = [
            None,
            Some(1),
            Some(2),
            Some(3),
            Some(4),
            Some(5),
            Some(400),
            Some(-3),
        ]
        .iter()
        .map(|n| retry_wait_hours(&status(None, 0, *n)))
        .collect();
        assert_eq!(waits, vec![2, 2, 4, 8, 16, 20, 20, 2]);
        // Never a full check, three failed in a row: 8 hours, not 2.
        let now = |h: i64| Timestamp(h.saturating_mul(HOUR_MICROS) + 1);
        let s = status(None, 1000, Some(3));
        assert!(!due(&s, now(1003)));
        assert!(!due(&s, now(1007)));
        assert!(due(&s, now(1008)));
        // A full check a day ago, the try after it failed: 2 hours.
        let s = status(Some(976), 1000, Some(1));
        assert!(!due(&s, now(1001)));
        assert!(due(&s, now(1002)));
    }
}
