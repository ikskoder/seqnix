//! The name-match scan: the system's derivation files against a local copy
//! of the NVD, through the `nvdscan` crate (vulnix's matching rules). It is
//! stored as `namematch.json` under the status row "name match (NVD)".
//!
//! What holds:
//!
//! - **Every package is looked at or the run fails.** A derivation file
//!   that cannot be read or parsed fails the whole scan, so the previous
//!   result stays and no finding closes on a package nobody looked at.
//!   Store paths with no derivation file anywhere (sources, scripts) are
//!   skipped as vulnix skips them, and counted.
//! - **The NVD copy is the whole NVD**, every yearly feed, reduced to what
//!   matching needs. After the first full download only the `modified`
//!   feed (the changes of the last 8 days) is applied, as long as it
//!   reaches back to what the copy already holds; otherwise every year is
//!   fetched again, and in any case every [`FULL_EVERY_DAYS`]. A full
//!   download that stops half way goes on from the last finished year.
//! - **A feed that looks wrong is a failed source**, never an empty copy:
//!   fewer records than it announces, a changes feed that is empty or older
//!   than [`STALE_DAYS`], a year with less than half of its records of the
//!   last copy, an unreadable record of a CVE in KEV (or any unreadable
//!   record when KEV is not known), or more than [`MAX_UNREADABLE`]
//!   unreadable records. Records dated more than a day ahead do not count
//!   as "current".
//! - **Within [`SCAN_MINUTES`]**, downloads included: the check runs in a
//!   unit stopped at 45 minutes. A full download cut off by it goes on at
//!   the next check. The regular full download (every [`FULL_EVERY_DAYS`])
//!   comes after the changes are applied and may stop half way without
//!   failing the scan.
//!
//! Unreadable records without an id count toward [`MAX_UNREADABLE`] only:
//! no hit can come from one (an id that is not a CVE id is dropped), and
//! for the changes the latest feed's count stands, as they cannot be told
//! apart.
//!
//! Deliberate differences from vulnix, beyond those of `nvdscan`: the whole
//! NVD instead of the last six years; a record seen in two feeds keeps the
//! newer `lastModified` (vulnix: the feed read last); an installed package
//! without a derivation file fails the scan (vulnix skips it); of two
//! derivations with the same name and patches the one first in path order
//! counts (vulnix: first in `nix path-info` order; they differ only when
//! the name holds no version and the environment's `version` does). A
//! content-addressed output whose recorded derivation file is gone is not
//! found through `--valid-derivers` (its path is not in the file) and is
//! counted as unchecked.

use crate::SourceError;
use crate::http::{Resp, http_get};
use crate::inventory::nix_store;
use crate::json::{Map, Value};
use crate::kev::{SCHEMA, is_cve};
use crate::process::{Job, RunError, Stream, run};
use crate::state::{load_json, read_capped};
use crate::store::parse_store_name;
use crate::time::{Timestamp, parse_iso};
use nvdscan::drv::{Package, package, parse_drv};
use nvdscan::feed::{Feed, Pieces, read_feed};
use nvdscan::nvd::{Db, Replace, scan};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where the feeds are.
pub const NVD_BASE: &str = "https://nvd.nist.gov/feeds/json/cve/2.0/";

/// The first year of the yearly feeds.
pub const FIRST_YEAR: i64 = 2002;

/// Bumped when the reduction keeps something new: the copy is then fetched
/// again, never read as "that field is empty". 2: the place of each node
/// (`nvdscan::nvd::Place`).
pub const REDUCTION: i64 = 2;

/// A full download at least this often, against changes that do not show
/// in `modified` (a record whose `lastModified` did not move).
pub const FULL_EVERY_DAYS: i64 = 90;

/// A changes feed whose newest record is older than this means the NVD
/// stopped publishing; the copy would quietly go stale.
pub const STALE_DAYS: i64 = 3;

/// How far back `modified` reaches (NVD: the last eight days), and the
/// margin taken off that.
const WINDOW_MICROS: i64 = 8 * DAY;
const MARGIN_MICROS: i64 = 6 * HOUR;

/// More unreadable records than this is a feed in a format this tool does
/// not know.
pub const MAX_UNREADABLE: usize = 200;

/// A packed yearly feed is at most this large (the largest one seen: 46 MB),
/// unpacked this large (549 MB); the changes feed (about 4 MB, 50 MB) less.
const MAX_PACKED: u64 = 512 << 20;
const MAX_UNPACKED: u64 = 6 << 30;
const MAX_PACKED_CHANGES: u64 = 128 << 20;
const MAX_UNPACKED_CHANGES: u64 = 1 << 30;

/// The whole scan, downloads included, stops after this: the check runs in
/// a unit that is stopped at 45 minutes. A full download that is cut off
/// goes on at the next check.
pub const SCAN_MINUTES: u64 = 20;

/// A record dated more than this after the tool's clock is left out when
/// judging how current the changes feed is.
const FUTURE_MICROS: i64 = DAY;

/// How long the regular full download may stay unfinished (cut off by the
/// network or the time) before the source counts as failed.
pub const REFRESH_GRACE_DAYS: i64 = 14;
const OVERDUE_MICROS: i64 = (FULL_EVERY_DAYS + REFRESH_GRACE_DAYS) * DAY;

/// A derivation file larger than this is not one Nix wrote (the largest
/// here is 91 kB).
const MAX_DRV: u64 = 32 << 20;

/// Paths per `nix-store` call.
const BATCH: usize = 500;

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;

/// What a scan needs from outside: the time, the cache directory, the KEV
/// state (an unreadable record of an exploited CVE fails the scan), a pause
/// between downloads.
pub struct Scan<'a> {
    pub now: Timestamp,
    pub cache: PathBuf,
    pub kev: &'a Value,
    /// GET of a feed's address within a time (`http_get`).
    pub get: &'a mut dyn FnMut(&str, u64, Duration) -> Result<Resp, SourceError>,
    /// When the scan must have finished.
    pub until: std::time::Instant,
    /// A body that is plain JSON is read as it is (test fixtures).
    pub plain_json: bool,
    /// nix-store, and `SEQNIX_TEST_DERIVATIONS` (a test hook of this port
    /// only: a directory whose `.drv` files stand for the closure).
    pub nix_store: String,
    pub test_drvs: Option<PathBuf>,
    /// The fewest records naming a product a whole copy may have (the real
    /// NVD has over 100 000; test fixtures a handful).
    pub min_with_products: usize,
    pub pause: &'a mut dyn FnMut(Duration),
    /// What the scan is doing now, for the terminal.
    pub progress: &'a mut dyn FnMut(&str),
}

fn err(s: impl Into<String>) -> SourceError {
    SourceError(s.into())
}

/// Why downloading stopped: the network or the time (the round goes on
/// next time), or a feed or the disk that is wrong (never waved through).
#[derive(Debug)]
enum Stop {
    Soft(SourceError),
    Hard(SourceError),
}

impl From<Stop> for SourceError {
    fn from(s: Stop) -> SourceError {
        match s {
            Stop::Soft(e) | Stop::Hard(e) => e,
        }
    }
}

fn hard(e: SourceError) -> Stop {
    Stop::Hard(e)
}

// ------------------------------------------------------------ derivations

/// The derivation files of the system's closure, as vulnix's `-C` finds
/// them: the recorded deriver when its file exists, else the smallest
/// valid one; and how many paths have none.
fn closure_drvs(ns: &str, system: &str) -> Result<(Vec<PathBuf>, Vec<String>), SourceError> {
    if !system.starts_with("/nix/store/") {
        return Err(err("the system is not a store path"));
    }
    let paths: Vec<String> = run(&[ns, "-qR", system], Duration::from_secs(120), &[0])?
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if !paths.iter().any(|p| p == system) {
        return Err(err("nix-store did not list the system in its own closure"));
    }
    let mut recorded: Vec<String> = Vec::with_capacity(paths.len());
    for chunk in paths.chunks(BATCH) {
        let mut cmd: Vec<&str> = vec![ns, "-qd"];
        cmd.extend(chunk.iter().map(String::as_str));
        let out = run(&cmd, Duration::from_secs(120), &[0])?;
        let lines: Vec<&str> = out.lines().collect();
        if lines.len() != chunk.len() {
            return Err(err(
                "nix-store gave derivers for a different number of paths",
            ));
        }
        recorded.extend(lines.iter().map(|l| l.to_string()));
    }
    let mut found: BTreeMap<&str, PathBuf> = BTreeMap::new();
    let mut missing: Vec<&str> = Vec::new();
    for (p, d) in paths.iter().zip(&recorded) {
        if d.ends_with(".drv") && Path::new(d).is_file() {
            found.insert(p, PathBuf::from(d));
        } else {
            missing.push(p);
        }
    }
    // Derivers that are on disk but not the recorded one: one call for all
    // paths, each file then says which outputs it builds.
    let wanted: HashSet<&str> = missing.iter().copied().collect();
    let mut valid: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for chunk in missing.chunks(BATCH) {
        let mut cmd: Vec<&str> = vec![ns, "--query", "--valid-derivers"];
        cmd.extend(chunk.iter().copied());
        let out = run(&cmd, Duration::from_secs(120), &[0])?;
        for d in out.lines().filter(|d| d.ends_with(".drv")) {
            let text = read_capped(Path::new(d), MAX_DRV)
                .map_err(|_| err("a derivation file of the system cannot be read"))?;
            let drv = parse_drv(&text).map_err(|e| err(e.0))?;
            for o in drv.outputs {
                if let Some(p) = wanted.get(o.as_str()) {
                    valid.entry(p).or_default().push(d.to_string());
                }
            }
        }
    }
    let mut none: Vec<String> = Vec::new();
    for p in missing {
        match valid.get(p).and_then(|v| v.iter().min()) {
            Some(d) => {
                found.insert(p, PathBuf::from(d));
            }
            None if p == system => return Err(err("the system's derivation file is missing")),
            None => none.push(p.to_string()),
        }
    }
    none.sort();
    none.dedup();
    let drvs: BTreeSet<PathBuf> = found.into_values().collect();
    Ok((drvs.into_iter().collect(), none))
}

/// The `.drv` files of a test directory, in name order.
fn test_drvs(dir: &Path) -> Result<Vec<PathBuf>, SourceError> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|_| err("the test derivations cannot be read"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "drv"))
        .collect();
    out.sort();
    Ok(out)
}

/// The packages of these derivation files. One that cannot be read fails
/// the scan.
fn packages(drvs: &[PathBuf]) -> Result<Vec<Package>, SourceError> {
    let mut out = Vec::new();
    for d in drvs {
        let text = read_capped(d, MAX_DRV)
            .map_err(|_| err("a derivation file of the system cannot be read"))?;
        let drv = parse_drv(&text).map_err(|e| err(e.0))?;
        if let Some(p) = package(&drv.env).map_err(|e| err(e.0))? {
            out.push(p);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ feeds

/// gzip's output as nvdscan's pieces; its exit code is checked at the end,
/// so a damaged file fails instead of being read as far as it unpacked.
struct Gunzip(Option<Stream>, std::time::Instant);

impl Pieces for Gunzip {
    fn next_piece(&mut self) -> Result<Option<Vec<u8>>, nvdscan::Error> {
        let Some(s) = self.0.as_mut() else {
            return Ok(None);
        };
        let failed = |e: RunError| {
            nvdscan::Error(match e {
                RunError::TooLarge => "an NVD feed unpacks into a suspiciously large file".into(),
                RunError::Timeout => "unpacking an NVD feed took too long".into(),
                _ => "an NVD feed cannot be unpacked".into(),
            })
        };
        // The stream's own deadline only bounds waiting for gzip; reading
        // that is slower than gzip is bounded here.
        if std::time::Instant::now() >= self.1 {
            return Err(failed(RunError::Timeout));
        }
        match s.next_piece().map_err(failed)? {
            Some(p) => Ok(Some(p)),
            None => {
                let code = self
                    .0
                    .take()
                    .map(Stream::finish)
                    .transpose()
                    .map_err(failed)?;
                if code != Some(0) {
                    return Err(nvdscan::Error(
                        "an NVD feed cannot be unpacked: the file is damaged".into(),
                    ));
                }
                Ok(None)
            }
        }
    }
}

/// Unpacks and reads one packed feed. Under test fixtures a body that is
/// plain JSON is read as it is.
fn read_packed(
    data: Vec<u8>,
    plain_json: bool,
    max_unpacked: u64,
    time: Duration,
) -> Result<Feed, SourceError> {
    if plain_json && data.first() == Some(&b'{') {
        let mut src = nvdscan::feed::InMemory::new(data, 1 << 20);
        return read_feed(&mut src).map_err(|e| err(e.0));
    }
    let prog = crate::process::find_program("SEQNIX_GZIP", "gzip")
        .ok_or_else(|| err("program gzip not found"))?
        .to_string_lossy()
        .into_owned();
    let cmd = [prog.as_str(), "-dc"];
    let mut job = Job::new(&cmd, time);
    job.input = Some(std::sync::Arc::new(data));
    job.env = Some(Vec::new());
    job.max_output = max_unpacked;
    let stream = Stream::start(&job).map_err(|e| match e {
        RunError::NotFound => err("program gzip not found"),
        _ => err("gzip could not be started"),
    })?;
    let until = std::time::Instant::now()
        .checked_add(time)
        .unwrap_or_else(std::time::Instant::now);
    read_feed(&mut Gunzip(Some(stream), until)).map_err(|e| err(e.0))
}

/// The time left for the scan, or the error that it ran out.
fn left(s: &Scan) -> Result<Duration, SourceError> {
    let d = s.until.saturating_duration_since(std::time::Instant::now());
    if d.is_zero() {
        return Err(out_of_time());
    }
    Ok(d)
}

fn out_of_time() -> SourceError {
    err("downloading the NVD takes longer than one check may take; it goes on at the next check")
}

/// Was a failure the scan's own deadline (curl and gzip stop a little
/// before it)?
fn near_deadline(s: &Scan) -> bool {
    s.until.saturating_duration_since(std::time::Instant::now()) < Duration::from_secs(5)
}

/// One feed: Ok(None) for a feed that is not there (404).
fn fetch(
    s: &mut Scan,
    name: &str,
    max_packed: u64,
    max_unpacked: u64,
) -> Result<Option<Feed>, Stop> {
    let url = format!("{NVD_BASE}nvdcve-2.0-{name}.json.gz");
    let time = left(s).map_err(Stop::Soft)?;
    let r = match (s.get)(&url, max_packed, time) {
        Ok(r) => r,
        // Cut off by the scan's own deadline: say so, not curl's timeout.
        Err(e) => {
            return Err(Stop::Soft(if near_deadline(s) { out_of_time() } else { e }));
        }
    };
    match r.status {
        200 => {}
        404 => return Ok(None),
        st => {
            return Err(Stop::Soft(err(format!(
                "the NVD feed {name} answered {st}"
            ))));
        }
    }
    let time = left(s).map_err(Stop::Soft)?;
    let feed = match read_packed(r.data, s.plain_json, max_unpacked, time) {
        Ok(f) => f,
        Err(_) if near_deadline(s) => return Err(Stop::Soft(out_of_time())),
        Err(e) => return Err(hard(e)),
    };
    if feed.total.and_then(|t| usize::try_from(t).ok()) != Some(feed.elements) {
        return Err(hard(err(format!(
            "the NVD feed {name} holds a different number of records than it says"
        ))));
    }
    Ok(Some(feed))
}

/// The newest and oldest `lastModified` of a feed, in UTC, leaving out
/// records dated in the future (one such record would make a feed that
/// stopped look current).
fn span(feed: &Feed, now: Timestamp) -> Result<(Timestamp, Timestamp), SourceError> {
    let mut oldest: Option<Timestamp> = None;
    let mut newest: Option<Timestamp> = None;
    for c in &feed.cves {
        let t = parse_iso(&c.modified)
            .ok_or_else(|| err("the NVD changes feed has a record without a date"))?;
        if t.0 > now.0.saturating_add(FUTURE_MICROS) {
            continue;
        }
        oldest = Some(oldest.map_or(t, |o| o.min(t)));
        newest = Some(newest.map_or(t, |n| n.max(t)));
    }
    match (oldest, newest) {
        (Some(o), Some(n)) => Ok((o, n)),
        _ => Err(err("the NVD changes feed is empty")),
    }
}

// ------------------------------------------------------------ the copy

/// The files of the copy: a reduced copy per year, the changes applied
/// since the last full download, and `state.json`.
struct Copy {
    dir: PathBuf,
}

/// A reduced feed as stored: the copy and its first line.
fn load_part(path: &Path, keep: &dyn Fn(&str) -> bool) -> Result<Option<(Map, Db)>, SourceError> {
    let data = match read_capped(path, 1 << 30) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(err("the local copy of the NVD cannot be read")),
    };
    let (header, db) = Db::load_only(&data, keep).map_err(|e| err(e.0))?;
    let Value::Object(h) = header else {
        return Err(err("the local copy of the NVD is damaged"));
    };
    Ok(Some((h, db)))
}

/// Only the first line of a stored part: None when there is none or it
/// cannot be read.
fn load_header(path: &Path) -> Option<Map> {
    use std::io::{BufRead, Read};
    let f = std::fs::File::open(path).ok()?;
    let mut line = Vec::new();
    std::io::BufReader::new(f.take(1 << 20))
        .read_until(b'\n', &mut line)
        .ok()?;
    match crate::json::parse(line.strip_suffix(b"\n")?).ok()? {
        Value::Object(h) => Some(h),
        _ => None,
    }
}

pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<(), SourceError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let failed = || err("the local copy of the NVD cannot be written");
    if let Some(dir) = path.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|_| failed())?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // The rename itself must reach the disk before the state names it.
        match path.parent() {
            Some(dir) => std::fs::File::open(dir)?.sync_all(),
            None => Ok(()),
        }
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.map_err(|_| failed())
}

fn strs(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

/// `<name>.tmp.<pid>` of one of the copy's own names: `state.json`,
/// `modified.txt` or `<year>.txt`.
fn is_leftover(file: &str) -> bool {
    let Some((name, pid)) = file.split_once(".tmp.") else {
        return false;
    };
    let own = name == "state.json"
        || name == "modified.txt"
        || name
            .strip_suffix(".txt")
            .is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()));
    own && !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit())
}

impl Copy {
    fn year(&self, y: i64) -> PathBuf {
        self.dir.join(format!("{y}.txt"))
    }

    fn changes(&self) -> PathBuf {
        self.dir.join("modified.txt")
    }

    fn state(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    /// Removes what a write that was cut off left (`<name>.tmp.<pid>`, the
    /// name one of the copy's own), and nothing else.
    fn drop_leftovers(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for e in entries.flatten() {
            if is_leftover(&e.file_name().to_string_lossy()) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// Writes one reduced feed with its first line.
    fn save_part(&self, path: &Path, db: &Db, header: Map) -> Result<(), SourceError> {
        write_atomic(path, &db.save(&Value::Object(header)))
    }
}

/// Records that could not be read: their ids, and how many had none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Unreadable {
    ids: BTreeSet<String>,
    unnamed: usize,
}

impl Unreadable {
    fn of_header(h: &Map) -> Unreadable {
        Unreadable {
            ids: strs(h.get("unreadable")).into_iter().collect(),
            unnamed: h
                .get("unnamed")
                .and_then(Value::as_i64)
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0),
        }
    }

    fn into_header(self, h: &mut Map) {
        h.insert(
            "unreadable".into(),
            Value::Array(self.ids.into_iter().map(Value::from).collect()),
        );
        h.insert(
            "unnamed".into(),
            Value::from(i64::try_from(self.unnamed).unwrap_or(i64::MAX)),
        );
    }

    fn count(&self) -> usize {
        self.ids.len().saturating_add(self.unnamed)
    }
}

/// Dates in one form ([`canonical`]); records dated well ahead of the
/// clock are kept with the time of the download as their date: kept, so
/// no match is lost, and not ahead, so a later change is not refused.
fn clamp_future(mut feed: Feed, now: Timestamp) -> Feed {
    let ahead = now.0.saturating_add(FUTURE_MICROS);
    for c in &mut feed.cves {
        match parse_iso(&c.modified) {
            Some(t) if t.0 > ahead => c.modified = canonical(now),
            Some(t) => c.modified = canonical(t),
            None => {}
        }
    }
    feed
}

/// A date in one form, UTC to the microsecond, so that the copy compares
/// dates as text in time order whatever form a feed writes them in.
fn canonical(t: Timestamp) -> String {
    format!(
        "{}.{:06}",
        t.iso().trim_end_matches('Z'),
        t.0.rem_euclid(1_000_000)
    )
}

/// A reduced feed and the records it could not read.
fn reduced(feed: Feed) -> (Db, Unreadable) {
    let mut db = Db::new();
    for c in feed.cves {
        db.put(c, Replace::Always);
    }
    let mut bad = Unreadable::default();
    for id in feed.unreadable {
        if id.is_empty() {
            bad.unnamed = bad.unnamed.saturating_add(1);
        } else {
            bad.ids.insert(id);
        }
    }
    (db, bad)
}

/// Unreadable records fail the scan when there are too many, when one is
/// an exploited CVE, or when KEV is not known (then nobody can say).
fn check_unreadable(bad: &Unreadable, kev: &Value) -> Result<(), SourceError> {
    if bad.count() > MAX_UNREADABLE {
        return Err(err(format!(
            "the NVD feeds have {} records in a format this tool cannot read",
            bad.count()
        )));
    }
    if bad.ids.is_empty() {
        return Ok(());
    }
    let Some(entries) = kev.get("entries").and_then(Value::as_object) else {
        return Err(err(
            "some NVD records cannot be read, and without KEV nobody can say whether they matter",
        ));
    };
    if let Some(id) = bad.ids.iter().find(|id| entries.get(id).is_some()) {
        return Err(err(format!(
            "the NVD record of {id}, which is exploited, cannot be read"
        )));
    }
    Ok(())
}

/// Writes the state of the copy (atomically, the directory synced).
fn save_state(copy: &Copy, st: &Map) -> Result<(), SourceError> {
    write_atomic(
        &copy.state(),
        crate::json::dump(&Value::Object(st.clone()), crate::json::COMPACT).as_bytes(),
    )
}

/// Fetches the yearly feeds: with `round` those not fetched since it
/// started, without it only those the copy does not hold at all. Outside a
/// round a missing current-year feed waits (its records are in the
/// changes); in a round it is accepted only while the changes feed reaches
/// back to January 1 and the copy never had that year, else the round
/// would replace the changes that hold that year's records.
fn fetch_years(
    copy: &Copy,
    s: &mut Scan,
    current_year: i64,
    round: Option<Timestamp>,
    window_start: Timestamp,
) -> Result<bool, Stop> {
    let mut first = true;
    let mut fetched_any = false;
    for y in FIRST_YEAR..=current_year {
        let path = copy.year(y);
        let previous = match round {
            None if path.exists() => continue,
            None => None,
            Some(_) => load_header(&path),
        };
        if let (Some(started), Some(h)) = (round, &previous)
            && h.get("fetched")
                .and_then(Value::as_str)
                .and_then(parse_iso)
                .is_some_and(|f| f >= started)
        {
            continue;
        }
        if !first {
            (s.pause)(Duration::from_secs(2));
        }
        first = false;
        // The year being downloaded among all of them, as a bar: in a
        // round the years fetched since it started are skipped.
        let count = |n: i64| usize::try_from(n.saturating_add(1)).unwrap_or(0);
        (s.progress)(&format!(
            "downloading {} years",
            crate::display::progress_bar(
                count(y.saturating_sub(FIRST_YEAR)),
                count(current_year.saturating_sub(FIRST_YEAR))
            )
        ));
        let Some(feed) = fetch(s, &y.to_string(), MAX_PACKED, MAX_UNPACKED)? else {
            // Early enough that the changes feed holds the whole year.
            let early = window_start <= crate::time::year_start(current_year) && !path.exists();
            if y == current_year && (round.is_none() || early) {
                continue;
            }
            return Err(hard(err(format!("the NVD feed for {y} is missing"))));
        };
        let (db, bad) = reduced(clamp_future(feed, s.now));
        let before = previous
            .as_ref()
            .and_then(|h| h.get("records"))
            .and_then(Value::as_i64)
            .and_then(|n| usize::try_from(n).ok());
        if let Some(before) = before
            && db.len().saturating_mul(2) < before
        {
            return Err(hard(err(format!(
                "the NVD feed for {y} holds less than half of its records of the last copy"
            ))));
        }
        let mut h = Map::new();
        h.insert("feed".into(), Value::from(y));
        h.insert("fetched".into(), Value::from(s.now.iso()));
        h.insert(
            "records".into(),
            Value::from(i64::try_from(db.len()).unwrap_or(i64::MAX)),
        );
        bad.into_header(&mut h);
        copy.save_part(&path, &db, h).map_err(hard)?;
        fetched_any = true;
    }
    Ok(fetched_any)
}

/// The year files of the copy, in order, as one Db, with when each year
/// was fetched and the records that could not be read.
struct Years {
    db: Db,
    fetched: BTreeMap<i64, Timestamp>,
    bad: Unreadable,
}

fn load_years(
    copy: &Copy,
    current_year: i64,
    keep: &dyn Fn(&str) -> bool,
) -> Result<Years, SourceError> {
    let mut bad = Unreadable::default();
    let mut db = Db::new();
    let mut fetched: BTreeMap<i64, Timestamp> = BTreeMap::new();
    for y in FIRST_YEAR..=current_year {
        let Some((h, part)) = load_part(&copy.year(y), keep)? else {
            if y == current_year {
                continue;
            }
            return Err(err("the local copy of the NVD is damaged"));
        };
        if let Some(f) = h.get("fetched").and_then(Value::as_str).and_then(parse_iso) {
            fetched.insert(y, f);
        }
        let u = Unreadable::of_header(&h);
        bad.ids.extend(u.ids);
        bad.unnamed = bad.unnamed.saturating_add(u.unnamed);
        for c in part.into_cves() {
            db.put(c, Replace::Always);
        }
    }
    Ok(Years { db, fetched, bad })
}

/// The whole copy: the years in order, then the changes over them (the
/// newer `lastModified` wins, so a year fetched again after the changes
/// stays right), and the records that could not be read.
fn assemble(
    copy: &Copy,
    current_year: i64,
    keep: &dyn Fn(&str) -> bool,
) -> Result<(Db, Unreadable), SourceError> {
    let years = load_years(copy, current_year, keep)?;
    with_changes(copy, years, keep, None)
}

/// The changes part over the years.
/// The changes part (its header and records) is `given` when the caller has
/// it in memory as it was just written, else read.
fn with_changes(
    copy: &Copy,
    years: Years,
    keep: &dyn Fn(&str) -> bool,
    given: Option<(Map, Db)>,
) -> Result<(Db, Unreadable), SourceError> {
    let Years {
        mut db,
        fetched,
        mut bad,
    } = years;
    let (h, changes) = match given {
        Some(g) => g,
        None => load_part(&copy.changes(), keep)?
            .ok_or_else(|| err("the local copy of the NVD is damaged"))?,
    };
    for c in changes.into_cves() {
        // A year fetched again (in a round that has not finished) is newer
        // than a change made well before (the yearly feeds are made
        // nightly, hence the 2 days): the change must not hide it.
        // CVE-1999 to CVE-2001 are in the 2002 feed.
        let year =
            c.id.strip_prefix("CVE-")
                .and_then(|r| r.get(..4))
                .and_then(|y| y.parse::<i64>().ok())
                .map(|y| y.max(FIRST_YEAR));
        // Only for a record the year copy lacks (unreadable or gone): one
        // it holds is settled by the newer `lastModified`, whatever the
        // year file's age.
        let superseded = db.get(&c.id).is_none()
            && match (year.and_then(|y| fetched.get(&y)), parse_iso(&c.modified)) {
                (Some(f), Some(m)) => m.0 < f.0.saturating_sub(2 * DAY),
                _ => false,
            };
        if superseded {
            continue;
        }
        bad.ids.remove(&c.id);
        db.put(c, Replace::UnlessOlder);
    }
    let u = Unreadable::of_header(&h);
    for id in &u.ids {
        db.remove(id);
    }
    bad.ids.extend(u.ids);
    bad.unnamed = bad.unnamed.saturating_add(u.unnamed);
    Ok((db, bad))
}

/// A round of yearly downloads: those not fetched since the round began
/// (a round that stopped goes on while the changes feed reaches back
/// to 2 days before it began), then the changes
/// feed over them. The state keeps the old reduction and dates until the
/// round is complete, so a round that stops is never taken as done.
#[allow(clippy::too_many_arguments)]
fn full_round(
    copy: &Copy,
    s: &mut Scan,
    state: &Map,
    modified: &Feed,
    window_start: Timestamp,
    covered: Timestamp,
    current_year: i64,
) -> Result<(), Stop> {
    let ts = |k: &str| state.get(k).and_then(Value::as_str).and_then(parse_iso);
    // A round goes on only while the changes feed reaches back to its
    // start: the changes replace those applied before.
    let started = ts("round_started")
        .filter(|t| {
            // Its first years were made up to 2 days before it began.
            t.0.saturating_sub(2 * DAY) >= window_start.0
                && state.get("round_reduction").and_then(Value::as_i64) == Some(REDUCTION)
        })
        .unwrap_or(s.now);
    let mut st = state.clone();
    st.insert("round_started".into(), Value::from(started.iso()));
    st.insert("round_reduction".into(), Value::from(REDUCTION));
    save_state(copy, &st).map_err(hard)?;
    fetch_years(copy, s, current_year, Some(started), window_start)?;
    let (db, bad) = reduced(modified.clone());
    let mut h = Map::new();
    bad.into_header(&mut h);
    copy.save_part(&copy.changes(), &db, h).map_err(hard)?;
    let mut st = Map::new();
    st.insert("reduction".into(), Value::from(REDUCTION));
    st.insert("covered".into(), Value::from(covered.iso()));
    st.insert("full_at".into(), Value::from(s.now.iso()));
    save_state(copy, &st).map_err(hard)
}

/// Whether the copy was never made whole: before that the scan downloads
/// every yearly feed (a few hundred MB, about 250 MB), which the
/// check says before it starts.
pub fn never_downloaded(cache: &Path) -> bool {
    let copy = Copy {
        dir: cache.to_path_buf(),
    };
    load_json(&copy.state(), Value::Null)
        .ok()
        .is_none_or(|v| v.get("full_at").and_then(Value::as_str).is_none())
}

/// True when the copy must be downloaded whole before a scan can use it:
/// never downloaded, or made by a reduction other than this build's (it is
/// fetched again, never read as "the new field is empty"). The scan is then
/// due at once, and a check waiting for it is catching up, not failing.
pub fn needs_whole_download(cache: &Path) -> bool {
    let copy = Copy {
        dir: cache.to_path_buf(),
    };
    load_json(&copy.state(), Value::Null).ok().is_none_or(|v| {
        v.get("full_at").and_then(Value::as_str).is_none()
            || v.get("reduction").and_then(Value::as_i64) != Some(REDUCTION)
    })
}

/// Removes the copy, for the setting `nvd` switched off: only the files
/// this module writes, never anything else in the directory, and nothing at
/// all when `dir` is not a real directory (a link may lead anywhere).
/// `state.json` goes first: a removal cut off half-way leaves no copy that
/// reads as whole, the next scan downloads everything again. The directory
/// itself goes only when it is then empty. True when something of the copy
/// or the directory is still there.
pub fn remove_copy(dir: &Path, current_year: i64) -> bool {
    use std::io::ErrorKind::NotFound;
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == NotFound => return false,
        Ok(m) if m.is_dir() => {}
        _ => return true,
    }
    let copy = Copy {
        dir: dir.to_path_buf(),
    };
    // state.json first, then every year file whatever its year (one written
    // while the clock ran ahead too) and the changes.
    let _ = current_year;
    let mut paths = vec![copy.state(), copy.changes()];
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name
                .strip_suffix(".txt")
                .is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
            {
                paths.push(e.path());
            }
        }
    }
    let mut left = false;
    for p in paths {
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == NotFound => {}
            Err(_) => left = true,
        }
    }
    copy.drop_leftovers();
    // Files of someone else's keep the folder: that is no failure.
    let folder_left = match std::fs::remove_dir(dir) {
        Ok(()) => false,
        Err(e) => !matches!(e.kind(), NotFound | std::io::ErrorKind::DirectoryNotEmpty),
    };
    left || folder_left
}

/// Brings the copy up to date and returns it whole.
fn update(s: &mut Scan) -> Result<(Db, Map), SourceError> {
    let copy = Copy {
        dir: s.cache.clone(),
    };
    copy.drop_leftovers();
    let state = load_json(&copy.state(), Value::Object(Map::new()))
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let ts = |k: &str| state.get(k).and_then(Value::as_str).and_then(parse_iso);
    let current_year = crate::time::civil_year(s.now);
    let same_format = state.get("reduction").and_then(Value::as_i64) == Some(REDUCTION);
    let age_due =
        ts("full_at").is_none_or(|t| s.now.0.saturating_sub(t.0) >= FULL_EVERY_DAYS * DAY);

    (s.progress)("downloading the NVD changes");
    let modified = fetch(s, "modified", MAX_PACKED_CHANGES, MAX_UNPACKED_CHANGES)?
        .ok_or_else(|| err("the NVD changes feed is missing"))?;
    // How current the feed is, leaving out records dated well ahead; then
    // those records are kept with today's date (not lost, and not blocking
    // later changes).
    let (oldest, newest) = span(&modified, s.now)?;
    let mut modified = clamp_future(modified, s.now);
    if s.now.0.saturating_sub(newest.0) > STALE_DAYS * DAY {
        return Err(err(format!(
            "the NVD has published no changes for more than {STALE_DAYS} days"
        )));
    }
    let window_start = Timestamp(
        oldest.0.max(
            newest
                .0
                .saturating_sub(WINDOW_MICROS)
                .saturating_add(MARGIN_MICROS),
        ),
    );
    let reaches = ts("covered").is_some_and(|c| window_start <= c);
    // A copy that cannot be read is fetched again, never read as empty. The
    // years read here are used again at the end unless a year file is
    // written in between: the copy is read once a scan, not twice.
    let read = load_years(&copy, current_year, &|_| true).and_then(|y| {
        load_part(&copy.changes(), &|_| true)?
            .map(|_| y)
            .ok_or_else(|| err("the local copy of the NVD is damaged"))
    });
    let readable = read.is_ok();
    let mut years = read.ok();
    let mut merged: Option<(Map, Db)> = None;
    let mut header = Map::new();

    if !same_format || !reaches || !readable {
        years = None;
        full_round(
            &copy,
            s,
            &state,
            &modified,
            window_start,
            newest,
            current_year,
        )?;
        header.insert("full".into(), Value::Bool(true));
    } else {
        // A year that began since the last download, then the changes,
        // merged into those already applied.
        if fetch_years(&copy, s, current_year, None, window_start)? {
            years = None;
        }
        let (mut changes, mut bad) = match load_part(&copy.changes(), &|_| true)? {
            Some((h, db)) => (db, Unreadable::of_header(&h)),
            None => return Err(err("the local copy of the NVD is damaged")),
        };
        // The feed itself is needed again only for the regular full
        // download; else it is moved, not copied.
        let feed = if age_due {
            modified.clone()
        } else {
            std::mem::take(&mut modified)
        };
        let (fresh, fresh_bad) = reduced(feed);
        for c in fresh.into_cves() {
            bad.ids.remove(&c.id);
            changes.put(c, Replace::UnlessOlder);
        }
        for id in &fresh_bad.ids {
            changes.remove(id);
        }
        bad.ids.extend(fresh_bad.ids);
        // Records without an id cannot be matched up: the latest count.
        bad.unnamed = fresh_bad.unnamed;
        let mut h = Map::new();
        bad.into_header(&mut h);
        copy.save_part(&copy.changes(), &changes, h.clone())?;
        // As written: not read from disk a third time this scan.
        merged = Some((h, changes));
        let mut st = state.clone();
        st.insert("covered".into(), Value::from(newest.iso()));
        save_state(&copy, &st)?;
        if age_due {
            // The regular full download, as far as it gets: the copy is
            // current through the changes feed either way, and an
            // unfinished round goes on next time.
            let st = load_json(&copy.state(), Value::Object(Map::new()))
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            years = None;
            merged = None;
            match full_round(&copy, s, &st, &modified, window_start, newest, current_year) {
                Ok(()) => {
                    header.insert("full".into(), Value::Bool(true));
                }
                Err(Stop::Hard(e)) => return Err(e),
                Err(Stop::Soft(e)) => {
                    // Waved through for a while only: then it is a failed
                    // source until the full download finishes.
                    let overdue =
                        ts("full_at").is_none_or(|t| s.now.0.saturating_sub(t.0) >= OVERDUE_MICROS);
                    if overdue {
                        return Err(err(format!(
                            "the regular full download of the NVD has not finished for {REFRESH_GRACE_DAYS} days: {}",
                            e.0
                        )));
                    }
                    header.insert("refresh".into(), Value::from(e.0));
                }
            }
        }
    }

    let (db, bad) = match years {
        Some(y) => with_changes(&copy, y, &|_| true, merged)?,
        None => assemble(&copy, current_year, &|_| true)?,
    };
    check_unreadable(&bad, s.kev)?;
    let with_nodes = db.iter().filter(|c| !c.nodes.is_empty()).count();
    // A feed whose layout changed reads as records without products.
    if with_nodes.saturating_mul(10) < db.len() || with_nodes < s.min_with_products {
        return Err(err(
            "the NVD copy names almost no products: the feeds may have changed their format",
        ));
    }
    header.insert(
        "records".into(),
        Value::from(i64::try_from(db.len()).unwrap_or(i64::MAX)),
    );
    header.insert(
        "unreadable".into(),
        Value::from(i64::try_from(bad.count()).unwrap_or(i64::MAX)),
    );
    Ok((db, header))
}

/// How many of these store paths are packages (a name with a version).
fn unseen_packages(paths: &[String]) -> usize {
    paths
        .iter()
        .filter(|p| {
            crate::store::store_name(p)
                .and_then(parse_store_name)
                .is_some()
        })
        .count()
}

/// What the copy in `dir` is now, as far as its files tell: each file's
/// name, size, inode and times (every part is written whole and renamed
/// into place, so a part written again has a new time). None when there is
/// no copy. The ranges kept from a reading of the copy (`check.rs`) are
/// used again while this and the CVEs asked for stay the same.
pub fn copy_stamp(dir: &Path, current_year: i64) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let copy = Copy {
        dir: dir.to_path_buf(),
    };
    // The version of this program: a reading made by another build (other
    // rules for the changes or the checks) is no reading of this one.
    let mut text = format!(
        "nvd-copy-v1 {} {REDUCTION} {current_year}\n",
        env!("CARGO_PKG_VERSION")
    );
    let mut paths = vec![copy.state(), copy.changes()];
    paths.extend((FIRST_YEAR..=current_year).map(|y| copy.year(y)));
    for (i, p) in paths.iter().enumerate() {
        match std::fs::symlink_metadata(p) {
            // The inode and ctime too: a copy put back from a backup or by
            // rsync may carry its old times, never its old inode and ctime.
            Ok(m) if m.is_file() => text.push_str(&format!(
                "{} {} {} {} {} {} {}\n",
                p.file_name()?.to_string_lossy(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ino(),
                m.ctime(),
                m.ctime_nsec()
            )),
            // The state and the changes make a copy; a year may be missing.
            Err(e) if i >= 2 && e.kind() == std::io::ErrorKind::NotFound => {
                text.push_str("-\n");
            }
            _ => return None,
        }
    }
    Some(crate::hash::hex(&crate::hash::sha256(text.as_bytes())))
}

/// The records of the reduced NVD copy (in `dir`) for `ids`, the CVEs the
/// matching may ask about (matching.rs, NVD as a judge that only raises),
/// and the day the copy covers. None when there is no copy (the name-match
/// scan has not run yet), an error when there is one that cannot be read
/// or does not pass the scan's own checks (an exploited record that cannot
/// be read, records that name almost no products: the feeds changed).
pub fn nvd_records(
    dir: &Path,
    current_year: i64,
    ids: &HashSet<String>,
    kev: &Value,
) -> Result<Option<(Vec<nvdscan::nvd::Cve>, String)>, SourceError> {
    let copy = Copy {
        dir: dir.to_path_buf(),
    };
    if !copy.changes().exists() {
        return Ok(None);
    }
    // A copy of another reduction is fetched again by the next scan, and
    // read as nothing until then.
    let state = load_json(&copy.state(), Value::Object(Map::new()))
        .map_err(|_| err("the local copy of the NVD cannot be read"))?;
    if state.get("reduction").and_then(Value::as_i64) != Some(REDUCTION) {
        return Err(err("the local copy of the NVD is of another format"));
    }
    let covered: String = state
        .get("covered")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .chars()
        .take(10)
        .collect();
    let (db, bad) = assemble(&copy, current_year, &|id| ids.contains(id))?;
    check_unreadable(&bad, kev)?;
    let with_nodes = db.iter().filter(|c| !c.nodes.is_empty()).count();
    if !db.is_empty() && (with_nodes == 0 || with_nodes.saturating_mul(10) < db.len()) {
        return Err(err(
            "the NVD copy names almost no products: the feeds may have changed their format",
        ));
    }
    Ok(Some((db.into_cves(), covered)))
}

/// The scan of every system in `resolved` (current, booted, next): `{schema,
/// ran, system, hits: [{pname, version, cves}], ...}`, plus `unchecked` (store paths with no derivation file) and `nvd` (the
/// copy). `system` is the current one. All of them, not only the current
/// one: after a switch the old version still runs until a restart, and a
/// scan of the current system alone closed its findings.
///
/// Under `SEQNIX_TEST_DERIVATIONS` the directory's `.drv` files are the
/// current system's closure and a subdirectory named after another root
/// (`booted`, `next`) that root's.
pub fn run_scan(resolved: &BTreeMap<String, String>, s: &mut Scan) -> Result<Value, SourceError> {
    let system = resolved
        .get("current")
        .cloned()
        .ok_or_else(|| err("no system to scan"))?;
    let mut all: BTreeSet<PathBuf> = BTreeSet::new();
    let mut unchecked: Vec<String> = Vec::new();
    for (label, root) in resolved {
        (s.progress)(&format!("reading the {label} system"));
        let (d, u) = match &s.test_drvs {
            Some(dir) if label == "current" => (test_drvs(dir)?, Vec::new()),
            Some(dir) if dir.join(label).is_dir() => (test_drvs(&dir.join(label))?, Vec::new()),
            Some(_) => continue,
            None => closure_drvs(&s.nix_store, root)?,
        };
        all.extend(d);
        unchecked.extend(u);
    }
    unchecked.sort();
    unchecked.dedup();
    let drvs: Vec<PathBuf> = all.into_iter().collect();
    // Paths without a derivation file are sources and scripts (27 here,
    // none of them a package). An installed package among them is one
    // nobody can look at: its findings must not close as "gone".
    let packages_unseen = unseen_packages(&unchecked);
    if packages_unseen > 0 {
        return Err(err(format!(
            "{packages_unseen} installed packages have no derivation file on this machine"
        )));
    }
    (s.progress)(&format!("reading the package recipes ({})", drvs.len()));
    let pkgs = packages(&drvs)?;
    let (db, nvd) = update(s)?;
    (s.progress)("matching names");
    let found = scan(&db, &pkgs).map_err(|e| err(e.0))?;
    let mut hits = Vec::new();
    for h in found {
        let Some(parsed) = parse_store_name(&h.name) else {
            continue;
        };
        let cves: Vec<Value> = h
            .cves
            .iter()
            .filter(|c| is_cve(c))
            .map(|c| Value::from(c.as_str()))
            .collect();
        if cves.is_empty() {
            continue;
        }
        let mut m = Map::new();
        m.insert("pname".into(), Value::from(parsed.pname));
        m.insert("version".into(), Value::from(parsed.version));
        m.insert("cves".into(), Value::Array(cves));
        hits.push(Value::Object(m));
    }
    let mut out = Map::new();
    out.insert("schema".into(), Value::from(SCHEMA));
    out.insert("ran".into(), Value::from(s.now.iso()));
    out.insert("system".into(), Value::from(system));
    out.insert("hits".into(), Value::Array(hits));
    out.insert(
        "unchecked".into(),
        Value::from(i64::try_from(unchecked.len()).unwrap_or(i64::MAX)),
    );
    out.insert("nvd".into(), Value::Object(nvd));
    Ok(Value::Object(out))
}

/// A feed through `http_get`, with the limits for the NVD.
pub fn get_feed(url: &str, max: u64, time: Duration) -> Result<Resp, SourceError> {
    http_get(url, max, time, "*/*", true)
}

/// nix-store as the inventory finds it.
pub fn default_nix_store() -> String {
    nix_store()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::run_job;
    use std::collections::HashMap;

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::var_os("TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let d = base.join(format!("seqnix-nm-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::create_dir_all(&d);
        d
    }

    #[test]
    fn removing_the_copy_touches_only_its_own_files() {
        let d = scratch("remove");
        let nvd = d.join("nvd");
        let _ = std::fs::create_dir_all(&nvd);
        for f in [
            "state.json",
            "modified.txt",
            "2002.txt",
            "2026.txt",
            "2026.txt.tmp.42",
            "notes.tmp.txt",
            "mine.txt",
        ] {
            let _ = std::fs::write(nvd.join(f), "x");
        }
        assert!(
            !remove_copy(&nvd, 2026),
            "someone else's files keep the folder, no failure"
        );
        let mut left: Vec<String> = std::fs::read_dir(&nvd)
            .map(|r| {
                r.flatten()
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect()
            })
            .unwrap_or_default();
        left.sort();
        assert_eq!(left, vec!["mine.txt", "notes.tmp.txt"]);
        // Only its own files: the folder goes.
        let _ = std::fs::remove_file(nvd.join("mine.txt"));
        let _ = std::fs::remove_file(nvd.join("notes.tmp.txt"));
        let _ = std::fs::write(nvd.join("state.json"), "x");
        assert!(!remove_copy(&nvd, 2026));
        assert!(!nvd.exists());
        assert!(!remove_copy(&nvd, 2026), "no copy, nothing to do");
        // A link may lead anywhere: nothing behind it is touched.
        let other = d.join("other");
        let _ = std::fs::create_dir_all(&other);
        let _ = std::fs::write(other.join("state.json"), "x");
        let _ = std::os::unix::fs::symlink(&other, &nvd);
        assert!(remove_copy(&nvd, 2026), "a link is left, and said");
        assert!(other.join("state.json").exists());
        assert!(is_leftover("1999.txt.tmp.7") && is_leftover("state.json.tmp.123"));
        assert!(
            !is_leftover("state.json.tmp.")
                && !is_leftover("a.txt.tmp.1")
                && !is_leftover("2026.txt.tmp.1x")
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    fn at(day: i64) -> Timestamp {
        parse_iso("2026-03-01T12:00:00Z").map_or(Timestamp(0), |t| {
            Timestamp(t.0.saturating_add(day.saturating_mul(DAY)))
        })
    }

    fn record(id: &str, product: &str, below: &str, modified: Timestamp) -> String {
        let m = modified.iso();
        let m = m.trim_end_matches('Z');
        format!(
            r#"{{"cve":{{"id":"{id}","lastModified":"{m}.000","configurations":[{{"nodes":[{{"cpeMatch":[{{"vulnerable":true,"criteria":"cpe:2.3:a:v:{product}:*:*:*:*:*:*:*:*","versionEndExcluding":"{below}"}}]}}]}}]}}}}"#
        )
    }

    fn feed(records: &[String]) -> Vec<u8> {
        format!(
            r#"{{"totalResults":{},"vulnerabilities":[{}]}}"#,
            records.len(),
            records.join(",")
        )
        .into_bytes()
    }

    /// The NVD as a test serves it, and what was asked of it.
    struct World {
        dir: PathBuf,
        feeds: HashMap<String, Vec<u8>>,
        asked: Vec<String>,
        kev: Value,
        drvs: PathBuf,
        seconds: u64,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl World {
        fn new(name: &str, day: i64) -> World {
            let dir = scratch(name);
            let drvs = dir.join("drvs");
            let _ = std::fs::create_dir_all(&drvs);
            let drv = r#"Derive([("out","/nix/store/a-foo-1.0","","")],[],[],"x","/b",[],[("name","foo-1.0"),("patches","")])"#;
            let _ = std::fs::write(drvs.join("a-foo-1.0.drv"), drv);
            let mut w = World {
                dir,
                feeds: HashMap::new(),
                asked: Vec::new(),
                kev: Value::Null,
                drvs,
                seconds: 600,
            };
            for y in FIRST_YEAR..=2026 {
                w.feeds.insert(
                    y.to_string(),
                    feed(&[
                        record(&format!("CVE-{y}-0001"), "foo", "2.0", at(-30)),
                        record(&format!("CVE-{y}-0002"), "bar", "2.0", at(-30)),
                    ]),
                );
            }
            w.modified(day, &[]);
            w
        }

        /// A changes feed made on `day`, reaching back 8 days.
        fn modified(&mut self, day: i64, extra: &[String]) {
            let mut recs = vec![
                record("CVE-2020-9000", "baz", "1", at(day.saturating_sub(8))),
                record("CVE-2020-9001", "baz", "1", at(day)),
            ];
            recs.extend(extra.iter().cloned());
            self.feeds.insert("modified".into(), feed(&recs));
        }

        fn run(&mut self, day: i64) -> Result<Value, SourceError> {
            self.asked.clear();
            let feeds = self.feeds.clone();
            let asked = &mut self.asked;
            let mut get = |url: &str, _: u64, _: Duration| -> Result<Resp, SourceError> {
                let name = url
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .trim_start_matches("nvdcve-2.0-")
                    .trim_end_matches(".json.gz")
                    .to_string();
                asked.push(name.clone());
                Ok(match feeds.get(&name) {
                    Some(d) if d.as_slice() == b"500" => Resp {
                        status: 500,
                        data: Vec::new(),
                        url: url.into(),
                        last_modified: String::new(),
                        date: None,
                    },
                    Some(d) => Resp {
                        status: 200,
                        data: d.clone(),
                        url: url.into(),
                        last_modified: String::new(),
                        date: None,
                    },
                    None => Resp {
                        status: 404,
                        data: Vec::new(),
                        url: url.into(),
                        last_modified: String::new(),
                        date: None,
                    },
                })
            };
            let mut pause = |_: Duration| {};
            let mut progress = |_: &str| {};
            let mut s = Scan {
                until: std::time::Instant::now()
                    .checked_add(Duration::from_secs(self.seconds))
                    .unwrap_or_else(std::time::Instant::now),
                now: at(day),
                cache: self.dir.join("cache"),
                kev: &self.kev,
                get: &mut get,
                plain_json: true,
                nix_store: "nix-store".into(),
                test_drvs: Some(self.drvs.clone()),
                min_with_products: 1,
                pause: &mut pause,
                progress: &mut progress,
            };
            let mut roots = BTreeMap::new();
            roots.insert("current".to_string(), "/nix/store/x-system".to_string());
            if self.drvs.join("booted").is_dir() {
                roots.insert("booted".to_string(), "/nix/store/y-system".to_string());
            }
            run_scan(&roots, &mut s)
        }
    }

    #[test]
    fn every_root_is_scanned() {
        // After a switch: the current system has foo 2.0 (past every
        // record), the booted one still foo 1.0 (before them).
        let mut w = World::new("roots", 0);
        let new = r#"Derive([("out","/nix/store/c-foo-2.0","","")],[],[],"x","/b",[],[("name","foo-2.0"),("patches","")])"#;
        let _ = std::fs::remove_file(w.drvs.join("a-foo-1.0.drv"));
        let _ = std::fs::write(w.drvs.join("c-foo-2.0.drv"), new);
        assert!(
            w.run(0).is_ok_and(|v| cves(&v).is_empty()),
            "the current system alone has nothing"
        );
        let old = r#"Derive([("out","/nix/store/a-foo-1.0","","")],[],[],"x","/b",[],[("name","foo-1.0"),("patches","")])"#;
        let _ = std::fs::create_dir_all(w.drvs.join("booted"));
        let _ = std::fs::write(w.drvs.join("booted").join("a-foo-1.0.drv"), old);
        w.modified(1, &[]);
        let both = w.run(1);
        let found = both.as_ref().map(cves).unwrap_or_default();
        assert_eq!(found.len(), 25, "the booted system's foo 1.0: {both:?}");
    }

    fn cves(v: &Value) -> Vec<String> {
        let mut out = Vec::new();
        for h in v.get("hits").and_then(Value::as_array).unwrap_or_default() {
            for c in h.get("cves").and_then(Value::as_array).unwrap_or_default() {
                out.push(c.as_str().unwrap_or_default().to_string());
            }
        }
        out
    }

    fn years_asked(w: &World) -> usize {
        w.asked.iter().filter(|a| *a != "modified").count()
    }

    #[test]
    fn full_then_changes() {
        let mut w = World::new("changes", 0);
        let first = w.run(0);
        assert_eq!(years_asked(&w), 25, "{first:?}");
        let found = first.as_ref().map(cves).unwrap_or_default();
        assert_eq!(found.len(), 25);
        assert!(
            first.is_ok_and(
                |v| v.get("hits").and_then(Value::as_array).map(<[Value]>::len) == Some(1)
            )
        );
        // Three days later only the changes, which add a CVE and drop one.
        let mut gone = record("CVE-2003-0001", "other", "2.0", at(2));
        gone = gone.replace("\"foo\"", "\"other\"");
        w.modified(3, &[record("CVE-2026-7777", "foo", "1.5", at(3)), gone]);
        let second = w.run(3);
        assert_eq!(w.asked, vec!["modified".to_string()], "{second:?}");
        let found = second.map(|v| cves(&v)).unwrap_or_default();
        assert!(found.contains(&"CVE-2026-7777".to_string()));
        assert!(!found.contains(&"CVE-2003-0001".to_string()));
        assert_eq!(found.len(), 25);
        // After a gap the changes feed no longer reaches back: all again.
        w.modified(14, &[]);
        let third = w.run(14);
        assert_eq!(years_asked(&w), 25, "{third:?}");
        // And every FULL_EVERY_DAYS in any case.
        w.modified(17, &[]);
        assert!(w.run(17).is_ok());
        assert_eq!(years_asked(&w), 0);
        w.modified(FULL_EVERY_DAYS.saturating_add(14), &[]);
        assert!(w.run(FULL_EVERY_DAYS.saturating_add(14)).is_ok());
        assert_eq!(years_asked(&w), 25);
    }

    #[test]
    fn a_new_year_is_in_the_same_scan() {
        // The last scan of the year, then one a week later: the new year's
        // feed is downloaded and its records count in that very scan (the
        // years read at its start are not the copy any more).
        let mut w = World::new("new-year", 300);
        assert!(w.run(300).is_ok());
        w.feeds.insert(
            "2027".into(),
            feed(&[record("CVE-2027-0001", "foo", "2.0", at(306))]),
        );
        w.modified(307, &[]);
        let next = w.run(307);
        assert_eq!(
            w.asked,
            vec!["modified".to_string(), "2027".to_string()],
            "{next:?}"
        );
        let found = next.map(|v| cves(&v)).unwrap_or_default();
        assert!(found.contains(&"CVE-2027-0001".to_string()), "{found:?}");
    }

    #[test]
    fn full_download_every_90_days() {
        let mut w = World::new("ninety", 0);
        assert!(w.run(0).is_ok());
        let mut full = Vec::new();
        let mut day = 3;
        while day <= 120 {
            w.modified(day, &[]);
            assert!(w.run(day).is_ok());
            if years_asked(&w) > 0 {
                full.push(day);
            }
            day = day.saturating_add(3);
        }
        assert_eq!(full, vec![90]);
    }

    #[test]
    fn feeds_that_look_wrong() {
        let mut w = World::new("wrong", 0);
        assert!(w.run(0).is_ok());
        // No changes published for days.
        w.modified(-4, &[]);
        assert!(w.run(0).is_err_and(|e| e.0.contains("no changes")));
        // An empty changes feed.
        w.feeds.insert("modified".into(), feed(&[]));
        assert!(w.run(0).is_err_and(|e| e.0.contains("empty")));
        // Fewer records than announced.
        w.feeds.insert(
            "modified".into(),
            br#"{"totalResults":5,"vulnerabilities":[]}"#.to_vec(),
        );
        assert!(w.run(0).is_err_and(|e| e.0.contains("different number")));
        // A year that lost most of its records, on the next full download.
        w.feeds.insert("2010".into(), feed(&[]));
        w.modified(30, &[]);
        assert!(w.run(30).is_err_and(|e| e.0.contains("less than half")));
    }

    #[test]
    fn unreadable_records() {
        let mut w = World::new("unreadable", 0);
        w.kev = crate::json::parse(br#"{"entries":{}}"#).unwrap_or(Value::Null);
        let bad = r#"{"cve":{"id":"CVE-2021-44228","metrics":{"cvssMetricV31":[]}}}"#.to_string();
        w.modified(0, &[bad]);
        let ok = w.run(0);
        assert!(ok.is_ok_and(|v| {
            v.get("nvd")
                .and_then(|n| n.get("unreadable"))
                .and_then(Value::as_i64)
                == Some(1)
        }));
        // The same record of a CVE in KEV fails the scan.
        w.kev = crate::json::parse(br#"{"entries":{"CVE-2021-44228":{}}}"#).unwrap_or(Value::Null);
        w.modified(1, &[]);
        assert!(w.run(1).is_err_and(|e| e.0.contains("CVE-2021-44228")));
    }

    #[test]
    fn review_cases() {
        // One record dated in the future does not make a stopped feed look
        // current.
        let mut w = World::new("future", 0);
        assert!(w.run(0).is_ok());
        w.modified(-10, &[record("CVE-2026-1", "x", "1", at(400))]);
        assert!(w.run(0).is_err_and(|e| e.0.contains("no changes")));
        // Such a record is kept (dated today), not lost.
        w.modified(1, &[record("CVE-2026-6000", "foo", "1.5", at(400))]);
        assert!(
            w.run(1)
                .is_ok_and(|v| cves(&v).contains(&"CVE-2026-6000".to_string()))
        );
        // Records without an id are counted one by one.
        let idless: Vec<String> = (0..300)
            .map(|_| r#"{"cve":{"id":5}}"#.to_string())
            .collect();
        w.modified(1, &idless);
        assert!(w.run(1).is_err_and(|e| e.0.contains("300 records")));
        // An unreadable record when KEV is not known.
        w.modified(
            1,
            &[r#"{"cve":{"id":"CVE-2021-1","metrics":{"cvssMetricV31":[]}}}"#.into()],
        );
        assert!(w.run(1).is_err_and(|e| e.0.contains("without KEV")));
        w.kev = crate::json::parse(br#"{"entries":{}}"#).unwrap_or(Value::Null);
        assert!(w.run(1).is_ok());
        // Out of time.
        w.seconds = 0;
        assert!(w.run(1).is_err_and(|e| e.0.contains("next check")));
    }

    #[test]
    fn reduction_bump_interrupted() {
        let mut w = World::new("bump", 0);
        assert!(w.run(0).is_ok());
        let state = w.dir.join("cache").join("state.json");
        let text = std::fs::read_to_string(&state).unwrap_or_default();
        let now = format!("\"reduction\":{REDUCTION}");
        let older = format!("\"reduction\":{}", REDUCTION.saturating_sub(1));
        let _ = std::fs::write(&state, text.replace(&now, &older));
        let good = w.feeds.get("2010").cloned().unwrap_or_default();
        w.feeds.insert("2010".into(), b"500".to_vec());
        w.modified(1, &[]);
        assert!(w.run(1).is_err());
        w.feeds.insert("2010".into(), good);
        assert!(w.run(1).is_ok());
        assert_eq!(years_asked(&w), 17);
        let after = std::fs::read_to_string(&state).unwrap_or_default();
        assert!(after.contains(&now) && !after.contains("round"), "{after}");
    }

    #[test]
    fn refresh_by_age_is_best_effort() {
        let mut w = World::new("refresh", 0);
        assert!(w.run(0).is_ok());
        w.feeds.insert("2010".into(), b"500".to_vec());
        let mut day = 3;
        while day < FULL_EVERY_DAYS {
            w.modified(day, &[]);
            assert!(w.run(day).is_ok());
            day = day.saturating_add(3);
        }
        // Due by age, a year fails: the scan still succeeds on the changes.
        w.modified(
            FULL_EVERY_DAYS,
            &[record("CVE-2026-8888", "foo", "9", at(FULL_EVERY_DAYS))],
        );
        let r = w.run(FULL_EVERY_DAYS);
        assert!(
            r.as_ref()
                .is_ok_and(|v| cves(v).contains(&"CVE-2026-8888".to_string())),
            "{r:?}"
        );
        assert!(r.is_ok_and(|v| v.get("nvd").and_then(|n| n.get("refresh")).is_some()));
        // Still failing for longer than the grace period: a failed source.
        let mut w2 = World::new("overdue", 0);
        assert!(w2.run(0).is_ok());
        w2.feeds.insert("2010".into(), b"500".to_vec());
        let mut d = 3;
        let mut first_err = None;
        while d
            <= FULL_EVERY_DAYS
                .saturating_add(REFRESH_GRACE_DAYS)
                .saturating_add(3)
        {
            w2.modified(d, &[]);
            if w2.run(d).is_err() && first_err.is_none() {
                first_err = Some(d);
            }
            d = d.saturating_add(3);
        }
        // The first scan on or after day 90 + 14 (scans every 3 days).
        assert_eq!(first_err, Some(105));
        // The round goes on from 2010 next time.
        let good = World::new("refresh-good", 0)
            .feeds
            .get("2010")
            .cloned()
            .unwrap_or_default();
        w.feeds.insert("2010".into(), good);
        let next = FULL_EVERY_DAYS.saturating_add(3);
        w.modified(next, &[]);
        assert!(w.run(next).is_ok());
        assert_eq!(years_asked(&w), 17);
    }

    #[test]
    fn second_review_cases() {
        // A current-year feed missing in the middle of the year fails the
        // round (it would drop that year's changes), and the changes stay.
        let mut w = World::new("year404", 0);
        assert!(w.run(0).is_ok());
        w.modified(3, &[record("CVE-2026-7777", "foo", "1.5", at(3))]);
        assert!(w.run(3).is_ok());
        let mut day = 6;
        while day < FULL_EVERY_DAYS {
            w.modified(day, &[]);
            assert!(w.run(day).is_ok());
            day = day.saturating_add(3);
        }
        // The changes still hold it before the full download.
        assert!(
            w.run(day.saturating_sub(3))
                .is_ok_and(|v| cves(&v).contains(&"CVE-2026-7777".to_string()))
        );
        w.feeds.remove("2026");
        w.modified(FULL_EVERY_DAYS, &[]);
        assert!(
            w.run(FULL_EVERY_DAYS)
                .is_err_and(|e| e.0.contains("2026 is missing"))
        );
        // The real yearly feed holds the record by then.
        w.feeds.insert(
            "2026".into(),
            feed(&[
                record("CVE-2026-0001", "foo", "2.0", at(-30)),
                record("CVE-2026-0002", "bar", "2.0", at(-30)),
                record("CVE-2026-7777", "foo", "1.5", at(3)),
            ]),
        );
        let next = FULL_EVERY_DAYS.saturating_add(1);
        w.modified(next, &[]);
        let r = w.run(next);
        assert!(r.is_ok_and(|v| cves(&v).contains(&"CVE-2026-7777".to_string())));

        // A year re-fetched in an unfinished round is not hidden by an older
        // change: here the record became unreadable, and it is in KEV.
        let mut w = World::new("mask", 0);
        w.kev = crate::json::parse(br#"{"entries":{"CVE-2015-0001":{}}}"#).unwrap_or(Value::Null);
        assert!(w.run(0).is_ok());
        w.modified(3, &[record("CVE-2015-0001", "foo", "2.0", at(3))]);
        assert!(w.run(3).is_ok());
        let mut day = 6;
        while day < FULL_EVERY_DAYS {
            w.modified(day, &[]);
            assert!(w.run(day).is_ok());
            day = day.saturating_add(3);
        }
        w.feeds.insert(
            "2015".into(),
            feed(&[
                r#"{"cve":{"id":"CVE-2015-0001","metrics":{"cvssMetricV31":[]}}}"#.into(),
                record("CVE-2015-0002", "bar", "2.0", at(-30)),
            ]),
        );
        w.feeds.insert("2016".into(), b"500".to_vec());
        w.modified(FULL_EVERY_DAYS, &[]);
        assert!(
            w.run(FULL_EVERY_DAYS)
                .is_err_and(|e| e.0.contains("CVE-2015-0001"))
        );
    }

    #[test]
    fn refresh_round_limits() {
        let mut w = World::new("limits", 0);
        assert!(w.run(0).is_ok());
        let mut day = 3;
        while day < FULL_EVERY_DAYS {
            w.modified(day, &[]);
            assert!(w.run(day).is_ok());
            day = day.saturating_add(3);
        }
        // A feed that looks wrong is no soft failure on the regular round.
        let y2010 = w.feeds.get("2010").cloned().unwrap_or_default();
        w.feeds.insert("2010".into(), feed(&[]));
        w.modified(FULL_EVERY_DAYS, &[]);
        assert!(
            w.run(FULL_EVERY_DAYS)
                .is_err_and(|e| e.0.contains("less than half"))
        );
        // A round stopped by the network is not resumed once the changes
        // feed no longer reaches back to its start.
        w.feeds.insert("2010".into(), b"500".to_vec());
        assert!(w.run(FULL_EVERY_DAYS).is_ok());
        w.feeds.insert("2010".into(), y2010);
        let later = FULL_EVERY_DAYS.saturating_add(6);
        let short = feed(&[
            record("CVE-2020-9000", "baz", "1", at(later.saturating_sub(1))),
            record("CVE-2020-9001", "baz", "1", at(later)),
        ]);
        w.feeds.insert("modified".into(), short);
        assert!(w.run(later).is_ok());
        assert_eq!(years_asked(&w), 25);
    }

    #[test]
    fn third_review_cases() {
        // A change of a record the (old) year copy holds is applied, even
        // when that copy is older than the 2-day margin.
        let mut w = World::new("stale-year", 0);
        assert!(w.run(0).is_ok());
        let mut day = 3;
        while day < FULL_EVERY_DAYS {
            let extra = if day == 84 {
                vec![record("CVE-2015-0002", "foo", "2.0", at(84))]
            } else {
                Vec::new()
            };
            w.modified(day, &extra);
            assert!(w.run(day).is_ok());
            day = day.saturating_add(3);
        }
        w.feeds.insert("2016".into(), b"500".to_vec());
        w.modified(FULL_EVERY_DAYS, &[]);
        let r = w.run(FULL_EVERY_DAYS);
        assert!(r.is_ok_and(|v| cves(&v).contains(&"CVE-2015-0002".to_string())));

        // A future date in a yearly feed does not block a later change.
        let mut w = World::new("future-year", 0);
        w.feeds.insert(
            "2014".into(),
            feed(&[
                record("CVE-2014-0001", "bar", "2.0", at(400)),
                record("CVE-2014-0002", "bar", "2.0", at(-30)),
            ]),
        );
        assert!(w.run(0).is_ok());
        w.modified(3, &[record("CVE-2014-0001", "foo", "2.0", at(3))]);
        assert!(
            w.run(3)
                .is_ok_and(|v| cves(&v).contains(&"CVE-2014-0001".to_string()))
        );
    }

    #[test]
    fn early_ids_live_in_2002() {
        let mut w = World::new("y2001", 0);
        w.kev = crate::json::parse(br#"{"entries":{"CVE-2001-0001":{}}}"#).unwrap_or(Value::Null);
        w.feeds.insert(
            "2002".into(),
            feed(&[
                record("CVE-2001-0001", "foo", "2.0", at(-30)),
                record("CVE-2002-0002", "bar", "2.0", at(-30)),
            ]),
        );
        assert!(w.run(0).is_ok());
        w.modified(3, &[record("CVE-2001-0001", "foo", "2.0", at(3))]);
        assert!(w.run(3).is_ok());
        let mut day = 6;
        while day < FULL_EVERY_DAYS {
            w.modified(day, &[]);
            assert!(w.run(day).is_ok());
            day = day.saturating_add(3);
        }
        w.feeds.insert(
            "2002".into(),
            feed(&[
                r#"{"cve":{"id":"CVE-2001-0001","metrics":{"cvssMetricV31":[]}}}"#.into(),
                record("CVE-2002-0002", "bar", "2.0", at(-30)),
            ]),
        );
        w.feeds.insert("2016".into(), b"500".to_vec());
        w.modified(FULL_EVERY_DAYS, &[]);
        assert!(
            w.run(FULL_EVERY_DAYS)
                .is_err_and(|e| e.0.contains("CVE-2001-0001"))
        );
    }

    #[test]
    fn resume_needs_margin() {
        let mut w = World::new("margin", 0);
        assert!(w.run(0).is_ok());
        let mut day = 3;
        while day < FULL_EVERY_DAYS {
            w.modified(day, &[]);
            assert!(w.run(day).is_ok());
            day = day.saturating_add(3);
        }
        let y2010 = w.feeds.get("2010").cloned().unwrap_or_default();
        w.feeds.insert("2010".into(), b"500".to_vec());
        w.modified(FULL_EVERY_DAYS, &[]);
        assert!(w.run(FULL_EVERY_DAYS).is_ok());
        w.feeds.insert("2010".into(), y2010);
        // Six days on, the changes reach back only to day 88.25: the years
        // fetched on day 90 may have been made up to 2 days before, so the
        // round starts over.
        let later = FULL_EVERY_DAYS.saturating_add(6);
        w.modified(later, &[]);
        assert!(w.run(later).is_ok());
        assert_eq!(years_asked(&w), 25);
    }

    #[test]
    fn new_year_without_its_feed() {
        // Day 308 is 2027-01-03, day 314 2027-01-09. Without a 2027 feed a
        // full download is fine while the changes reach back to January 1,
        // and fails after that.
        let mut w = World::new("jan5", 308);
        assert!(w.run(308).is_ok());
        let mut w = World::new("jan11", 314);
        assert!(w.run(314).is_err_and(|e| e.0.contains("2027 is missing")));
    }

    #[test]
    fn resumes_and_repairs() {
        let mut w = World::new("resume", 0);
        let good = w.feeds.get("2010").cloned().unwrap_or_default();
        w.feeds.insert("2010".into(), b"500".to_vec());
        assert!(w.run(0).is_err());
        assert_eq!(years_asked(&w), 9);
        w.feeds.insert("2010".into(), good);
        assert!(w.run(0).is_ok());
        assert_eq!(
            w.asked
                .iter()
                .find(|a| *a != "modified")
                .map(String::as_str),
            Some("2010")
        );
        assert_eq!(years_asked(&w), 17);
        // A damaged part of the copy is fetched again, never read as empty.
        let _ = std::fs::write(w.dir.join("cache").join("2015.txt"), "x");
        w.modified(1, &[]);
        assert!(w.run(1).is_ok());
        assert_eq!(years_asked(&w), 25);
    }

    #[test]
    fn packed() {
        let doc = br#"{"totalResults":0,"vulnerabilities":[]}"#.to_vec();
        let args = ["gzip", "-c"];
        let mut job = Job::new(&args, Duration::from_secs(10));
        job.input = Some(std::sync::Arc::new(doc.clone()));
        let gz = run_job(&job).map(|o| o.stdout).unwrap_or_default();
        assert!(
            read_packed(gz.clone(), false, 1 << 20, Duration::from_secs(10))
                .is_ok_and(|f| f.elements == 0)
        );
        // Cut short: gzip reports it with its exit code, the JSON is whole.
        let cut = gz
            .get(..gz.len().saturating_sub(4))
            .unwrap_or_default()
            .to_vec();
        assert!(
            read_packed(cut, false, 1 << 20, Duration::from_secs(10))
                .is_err_and(|e| e.0.contains("damaged"))
        );
        // Plain JSON only where the caller allows it.
        assert!(read_packed(doc.clone(), true, 1 << 20, Duration::from_secs(10)).is_ok());
        assert!(read_packed(doc, false, 1 << 20, Duration::from_secs(10)).is_err());
    }

    #[test]
    fn derivations() {
        let mut w = World::new("drvs", 0);
        let _ = std::fs::write(w.drvs.join("b-broken.drv"), "Derive(");
        assert!(w.run(0).is_err_and(|e| e.0.contains("derivation file")));
    }

    /// A stand-in program written by a child process (a file this process
    /// wrote itself can be busy for another test's child).
    fn stub(path: &Path, script: &str) {
        let p = path.to_string_lossy().into_owned();
        let args = [
            "/bin/sh",
            "-c",
            "cat > \"$1\" && chmod 755 \"$1\"",
            "sh",
            p.as_str(),
        ];
        let mut job = Job::new(&args, Duration::from_secs(10));
        job.input = Some(std::sync::Arc::new(script.as_bytes().to_vec()));
        assert!(run_job(&job).is_ok_and(|o| o.code == 0));
    }

    #[test]
    fn closure() {
        let d = scratch("closure");
        let drv = |out: &str| {
            format!(r#"Derive([("out","{out}","","")],[],[],"x","/b",[],[("name","n")])"#)
        };
        let rec = d.join("rec.drv");
        let v1 = d.join("v-b.drv");
        let v2 = d.join("v-a.drv");
        let _ = std::fs::write(&rec, drv("/nix/store/s-system"));
        let _ = std::fs::write(&v1, drv("/nix/store/b-lib"));
        let _ = std::fs::write(&v2, drv("/nix/store/b-lib"));
        let ns = d.join("nix-store");
        stub(
            &ns,
            &format!(
                "#!/bin/sh\ncase \"$1\" in\n-qR) printf '/nix/store/s-system\\n/nix/store/b-lib\\n/nix/store/c-src\\n' ;;\n-qd) printf '{}\\n/nix/store/gone.drv\\nunknown-deriver\\n' ;;\n--query) printf '{}\\n{}\\n' ;;\nesac\n",
                rec.display(),
                v1.display(),
                v2.display()
            ),
        );
        let ns = ns.to_string_lossy().into_owned();
        let got = closure_drvs(&ns, "/nix/store/s-system");
        assert_eq!(
            got,
            Ok((
                vec![rec.clone(), v2.clone()],
                vec!["/nix/store/c-src".to_string()]
            ))
        );
        assert!(closure_drvs(&ns, "/tmp/x").is_err());
        let left = [
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-source".to_string(),
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-strip.sh".to_string(),
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-libfoo-1.2".to_string(),
        ];
        assert_eq!(unseen_packages(&left), 1);
        // The system itself must have its derivation file.
        stub(
            d.join("nix-store").as_path(),
            "#!/bin/sh\ncase \"$1\" in\n-qR) printf '/nix/store/s-system\\n' ;;\n-qd) printf 'unknown-deriver\\n' ;;\nesac\n",
        );
        assert!(closure_drvs(&ns, "/nix/store/s-system").is_err_and(|e| e.0.contains("system")));
        let _ = std::fs::remove_dir_all(&d);
    }
}
