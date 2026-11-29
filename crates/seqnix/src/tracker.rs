//! The nixpkgs security tracker: a person has confirmed which package a
//! vulnerability belongs to. This is the reading of its issues; the paced
//! walk over its pages is `sync_tracker`.
//!
//! `trim_issue` refuses some values of the wrong type as an error and reads
//! others as nothing (a string or an object where a list belongs gives no
//! items). Codes, CVE ids and states are ASCII only and
//! without a trailing newline, a text field that is not text counts as
//! empty, and a version constraint that cannot be read is kept as `[status,
//! null]` (`["affected", null]` without a status that is text), which
//! judges as "unknown": dropped, `<1.0` next to an unreadable bound once
//! called 1.2 "not affected".

use crate::SourceError;
use crate::json::{Map, Number, Value};
use crate::kev::is_cve;
use crate::text::clean;
use crate::time::parse_iso;

/// `^NIXPKGS-\d{4}-\d{1,6}$`, ASCII digits, nothing after.
pub fn is_code(s: &str) -> bool {
    let digits = |s: &str, min: usize, max: usize| {
        (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
    };
    s.strip_prefix("NIXPKGS-")
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(y, n)| digits(y, 4, 4) && digits(n, 1, 6))
}

fn format_changed(what: &str) -> SourceError {
    SourceError(format!("the format changed ({what})"))
}

/// What `for x in (v or [])` goes over.
enum Seq<'a> {
    Values(&'a [Value]),
    /// Characters of a string or keys of an object: that many items, each
    /// a string.
    Strings(usize),
}

fn seq<'a>(v: Option<&'a Value>, what: &str) -> Result<Seq<'a>, SourceError> {
    match v {
        None => Ok(Seq::Values(&[])),
        Some(v) if !v.truthy() => Ok(Seq::Values(&[])),
        Some(Value::Array(a)) => Ok(Seq::Values(a)),
        Some(Value::String(s)) => Ok(Seq::Strings(s.chars().count())),
        Some(Value::Object(m)) => Ok(Seq::Strings(m.len())),
        Some(_) => Err(format_changed(what)),
    }
}

/// The objects of a sequence whose every item must have `.get`.
fn objects<'a>(v: Option<&'a Value>, what: &str) -> Result<Vec<&'a Map>, SourceError> {
    match seq(v, what)? {
        Seq::Strings(0) => Ok(Vec::new()),
        Seq::Strings(_) => Err(format_changed(what)),
        Seq::Values(items) => items
            .iter()
            .map(|x| x.as_object().ok_or_else(|| format_changed(what)))
            .collect(),
    }
}

/// What `(v or {}).items()` goes over.
fn items<'a>(v: Option<&'a Value>, what: &str) -> Result<Vec<(&'a str, &'a Value)>, SourceError> {
    match v {
        None => Ok(Vec::new()),
        Some(v) if !v.truthy() => Ok(Vec::new()),
        Some(Value::Object(m)) => Ok(m.iter().collect()),
        Some(_) => Err(format_changed(what)),
    }
}

fn text<'a>(m: &'a Map, key: &str) -> &'a str {
    m.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn first(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// `^[A-Z_]{1,20}$`, nothing after.
fn is_state(s: &str) -> bool {
    (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
}

/// A number as Python's `isinstance(x, (int, float))` sees it: a bool is
/// one too.
fn number_like(v: &Value) -> Option<f64> {
    match v {
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

fn suggestion(s: &Map) -> Result<Option<Value>, SourceError> {
    let Some(cve) = s
        .get("cve_id")
        .and_then(Value::as_str)
        .filter(|c| is_cve(c))
    else {
        return Ok(None);
    };
    let mut cvss: Option<(f64, String, String)> = None;
    for m in objects(s.get("metrics"), "metrics")? {
        let Some(score_value) = m.get("base_score") else {
            continue;
        };
        if !matches!(score_value, Value::Number(_) | Value::Bool(_)) {
            continue;
        }
        let Some(score) = number_like(score_value) else {
            return Err(format_changed("a score too large"));
        };
        if cvss.as_ref().is_none_or(|c| score > c.0) {
            cvss = Some((
                score,
                clean(text(m, "base_severity"), 12),
                clean(text(m, "vector_string"), 120),
            ));
        }
    }
    let mut pk = Map::new();
    for (attr, pv) in items(s.get("packages"), "packages")? {
        let Some(pv) = pv.as_object().filter(|_| attr.chars().count() <= 200) else {
            continue;
        };
        let mut br = Map::new();
        for (b, bv) in items(pv.get("branches"), "branches")? {
            let Some(bv) = bv.as_object() else { continue };
            let Some(version) = bv.get("version").and_then(Value::as_str) else {
                continue;
            };
            br.insert(
                clean(b, 40),
                Value::from(vec![
                    clean(version, 60).into(),
                    clean(text(bv, "status"), 12).into(),
                ]),
            );
        }
        pk.insert(attr.to_string(), Value::Object(br));
    }
    let mut ap = Vec::new();
    for prod in objects(s.get("affected_products"), "affected products")? {
        // A constraint that cannot be read stays, as one that says "the
        // answer is open" (no text): dropped, the readable ones next to it
        // could call an affected version "not affected".
        let unreadable = |status: &str| Value::from(vec![status.into(), Value::Null]);
        let mut cons = Vec::new();
        match seq(prod.get("version_constraints"), "version constraints")? {
            Seq::Values(list) => {
                for vc in list {
                    cons.push(match vc.as_array() {
                        Some([Value::String(op), Value::String(v)]) => {
                            Value::from(vec![first(op, 20).into(), first(v, 120).into()])
                        }
                        Some([Value::String(op), _]) => unreadable(&first(op, 20)),
                        _ => unreadable("affected"),
                    });
                }
            }
            Seq::Strings(0) => {}
            Seq::Strings(_) => cons.push(unreadable("affected")),
        }
        ap.push(Value::from(vec![
            clean(text(prod, "name"), 80).into(),
            Value::Array(cons),
        ]));
    }
    let mut out = Map::new();
    out.insert("cve".into(), cve.into());
    out.insert("title".into(), clean(text(s, "title"), 200).into());
    out.insert(
        "cvss".into(),
        cvss.map_or(Value::Null, |(score, sev, vec)| {
            Value::from(vec![
                Number::from_f64(score).map_or(Value::Null, Value::Number),
                sev.into(),
                vec.into(),
            ])
        }),
    );
    out.insert("pk".into(), Value::Object(pk));
    out.insert("ap".into(), Value::Array(ap));
    // The start of the description is kept for judging the wording and for
    // nothing else: it is never displayed, exported or notified.
    out.insert("desc".into(), clean(text(s, "description"), 800).into());
    Ok(Some(Value::Object(out)))
}

/// Keep what matching needs, drop the rest (a raw page is 260 KB, mostly
/// maintainers).
pub fn trim_issue(it: &Value, now_s: &str) -> Result<Value, SourceError> {
    let Some(it) = it.as_object() else {
        return Err(format_changed("an issue that is not an object"));
    };
    let Some(code) = it
        .get("code")
        .and_then(Value::as_str)
        .filter(|c| is_code(c))
    else {
        return Err(SourceError(
            "issue without a NIXPKGS-\u{2026} code: the tracker's response format changed".into(),
        ));
    };
    let created = it.get("created_at").and_then(Value::as_str);
    let Some(created) = created.filter(|c| parse_iso(c).is_some()) else {
        return Err(SourceError(format!("{code}: no creation date")));
    };
    let mut sugs = Vec::new();
    match seq(it.get("suggestions"), "suggestions")? {
        Seq::Strings(0) => {}
        Seq::Strings(_) => {
            return Err(SourceError(format!(
                "{code}: suggestions came back unexpanded"
            )));
        }
        Seq::Values(list) => {
            for s in list {
                let Some(s) = s.as_object() else {
                    return Err(SourceError(format!(
                        "{code}: suggestions came back unexpanded"
                    )));
                };
                if let Some(v) = suggestion(s)? {
                    sugs.push(v);
                }
            }
        }
    }
    let gh = it
        .get("github_issue")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let state: Vec<Value> = gh
        .get("state")
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .filter(|s| is_state(s))
        .take(3)
        .map(Value::from)
        .collect();
    let number = match gh.get("number") {
        Some(v @ Value::Bool(_)) => v.clone(),
        Some(v @ Value::Number(n)) if n.is_int() => v.clone(),
        _ => Value::Null,
    };
    let mut g = Map::new();
    g.insert("number".into(), number);
    g.insert("state".into(), Value::Array(state));
    g.insert("seen".into(), now_s.into());
    let mut out = Map::new();
    out.insert("code".into(), code.into());
    out.insert("title".into(), clean(text(it, "title"), 200).into());
    out.insert("created".into(), created.into());
    out.insert("status".into(), clean(text(it, "status"), 4).into());
    out.insert("gh".into(), Value::Object(g));
    out.insert("sug".into(), Value::Array(sugs));
    Ok(Value::Object(out))
}

/// More pages than this in one run is not a normal day: stop and go on in
/// the next run.
pub const TRACKER_MAX_PAGES: u32 = 160;

/// Pages of the window read again in each run, after the new ones: the list
/// has no "changed since", so an issue edited after it was published is
/// seen only when its page is read again. With about 130 pages in the
/// 90-day window and a check a day, the window is read again every two
/// weeks, which is what one new installation's first run costs the tracker.
pub const TRACKER_REREAD_PAGES: u32 = 10;

/// Hours between two runs that read old issues again: the reasoning above
/// counts a check a day, and a retry after a failed source (2, 4, 8 hours) or
/// a check started by hand would otherwise read 10 more old pages each time.
/// The same 20 hours as `check::DUE_AFTER_HOURS`, so a daily check rereads.
pub const REREAD_EVERY_HOURS: i64 = 20;

/// Runs in a row reading older issues again may fail before a page that
/// fails is stepped over.
pub const REREAD_TRIES: i64 = 3;

pub const TRACKER_URL: &str =
    "https://tracker.security.nixos.org/api/v1/issues?expand=suggestions&page=";

/// What the walk needs from outside: a page by number (status and JSON),
/// with the words that say how far the walk has come while it is read, the
/// pause between requests, and a log line.
pub struct Walk<'a> {
    pub get: &'a mut dyn FnMut(u32, &str) -> crate::http::JsonAnswer,
    pub pause: &'a mut dyn FnMut(),
    pub log: &'a mut dyn FnMut(String),
}

/// A count kept in the watermark, 0 when there is none.
fn wm_count(wm: &Map, key: &str) -> i64 {
    wm.get(key).and_then(Value::as_i64).unwrap_or(0).max(0)
}

/// A string value that is not empty.
fn wm_str(wm: &Map, key: &str) -> Option<String> {
    wm.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn created(issue: &Value) -> Result<&str, SourceError> {
    issue
        .get("created")
        .and_then(Value::as_str)
        .ok_or_else(|| SourceError("the local tracker copy is damaged".into()))
}

/// What the walk is doing, for the words shown while a page is read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// New issues on top of a copy that was whole: a page or two.
    New,
    /// Filling the window (the first run, or one that goes on with it):
    /// the pages go down in time towards its start.
    Window,
    /// Reading old issues again: the pages read so far in this run.
    Again(u32),
}

/// How far the walk has come, in words for the line of the running step:
/// the window as days from now back to the oldest issue reached, since the
/// number of its pages is known only at its bottom (the list is newest
/// first and says only how many issues the whole tracker holds).
fn progress(stage: Stage, page: u32, reached: Option<&str>, target: &str, now: &str) -> String {
    const DAY: i64 = 86_400_000_000;
    match stage {
        Stage::New => format!("new issues, page {page}\u{2026}"),
        Stage::Again(read) => format!(
            "older issues again {}",
            crate::display::progress_bar(
                usize::try_from(read).unwrap_or(usize::MAX),
                usize::try_from(TRACKER_REREAD_PAGES).unwrap_or(usize::MAX)
            )
        ),
        Stage::Window => {
            let Some(now) = parse_iso(now) else {
                return format!("reading page {page}\u{2026}");
            };
            let days = |t: Option<&str>| {
                t.and_then(parse_iso).map_or(0, |t| {
                    usize::try_from(now.0.saturating_sub(t.0).div_euclid(DAY)).unwrap_or(0)
                })
            };
            let total = days(Some(target));
            let done = days(reached).min(total);
            format!(
                "{} days, page {page}",
                crate::display::progress_bar(done, total)
            )
        }
    }
}

struct State<'w, 'a> {
    issues: Map,
    wm: Map,
    pages: u32,
    last_len: usize,
    last_count: i64,
    /// The newest creation date on the page absorbed last.
    last_newest: Option<String>,
    now_s: String,
    /// The start of the window as asked for today (`target` may be older:
    /// a window is never shrunk), where a round of reading again ends.
    window: String,
    /// The start of the window the walk fills (`target`), and what it does.
    target: String,
    stage: Stage,
    /// The oldest issue the window holds so far.
    reached: Option<String>,
    walk: &'w mut Walk<'a>,
}

impl State<'_, '_> {
    fn fetch(&mut self, page: u32) -> Result<Option<Vec<Value>>, SourceError> {
        if self.pages > 0 {
            (self.walk.pause)();
        }
        self.pages = self.pages.saturating_add(1);
        if let Stage::Again(read) = self.stage {
            self.stage = Stage::Again(read.saturating_add(1));
        }
        let shown = progress(
            self.stage,
            page,
            self.reached.as_deref(),
            &self.target,
            &self.now_s,
        );
        let (status, data) = (self.walk.get)(page, &shown)?;
        if status == 404 {
            // Past the last page, unless the list said there is more: then
            // a page went missing in the middle and this is not the end.
            let have = i64::try_from(self.issues.len()).unwrap_or(i64::MAX);
            if self.last_len == 10 && self.last_count != 0 && have < self.last_count {
                return Err(SourceError(format!(
                    "tracker page {page} disappeared in the middle of the list"
                )));
            }
            return Ok(None);
        }
        if status == 429 {
            return Err(SourceError("the tracker asks to wait (429)".into()));
        }
        if status != 200 {
            return Err(SourceError(format!("the tracker answered {status}")));
        }
        let data = data.unwrap_or(Value::Null);
        let Some(results) = data.get("results").and_then(Value::as_array) else {
            return Err(SourceError("the tracker's response format changed".into()));
        };
        self.last_len = results.len();
        // Python's isinstance(x, int): a bool is one too.
        self.last_count = match data.get("count") {
            Some(Value::Bool(b)) => i64::from(*b),
            Some(Value::Number(n)) if n.is_int() => n.as_i64().unwrap_or(i64::MAX),
            _ => 0,
        };
        Ok(Some(results.to_vec()))
    }

    /// Takes in a page: how many of its issues were known, and the oldest
    /// creation date on it.
    fn absorb(&mut self, results: &[Value]) -> Result<(usize, Option<String>), SourceError> {
        let mut known = 0usize;
        let mut oldest: Option<String> = None;
        self.last_newest = None;
        for it in results {
            if it.as_object().is_none() {
                return Err(SourceError(
                    "the tracker's response holds something other than an issue".into(),
                ));
            }
            let mut t = trim_issue(it, &self.now_s)?;
            let code = t
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            // An issue that came without suggestions (the field missing,
            // null, empty, or none of them readable) keeps the ones known:
            // read as empty, its findings closed while the package was as
            // vulnerable as before. Not a failure of the source: one such
            // issue on the first page would stop every run.
            let has = |v: &Value| {
                v.get("sug")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            };
            if !has(&t)
                && let Some(old) = self.issues.get(&code).filter(|o| has(o))
                && let (Some(sug), Some(m)) = (old.get("sug").cloned(), t.as_object_mut())
            {
                m.insert("sug".into(), sug);
            }
            let c = created(&t)?.to_string();
            if self.issues.contains_key(&code) {
                known = known.saturating_add(1);
            }
            self.issues.insert(code, t);
            if self.last_newest.as_ref().is_none_or(|n| c > *n) {
                self.last_newest = Some(c.clone());
            }
            if oldest.as_ref().is_none_or(|o| c < *o) {
                oldest = Some(c);
            }
        }
        if let Some(o) = &oldest
            && self.reached.as_ref().is_none_or(|r| o < r)
        {
            self.reached = Some(o.clone());
        }
        Ok((known, oldest))
    }

    fn walk(&mut self, target: &str, newest_before: Option<&str>) -> Result<(), SourceError> {
        let whole_before = wm_str(&self.wm, "complete_back_to").is_some();
        self.target = target.to_string();
        self.stage = if whole_before {
            Stage::New
        } else {
            Stage::Window
        };
        // A window filled in part before: the new issues on top are read
        // first, and the bar starts where the copy reaches.
        if !whole_before {
            self.reached = wm_str(&self.wm, "partial_back_to");
        }
        // Head: new issues since the last run.
        let stop_at = wm_str(&self.wm, "resync_to");
        let mut head_oldest: Option<String> = None;
        let mut head_last = 0u32;
        let mut fresh = 0usize;
        let mut page = 1u32;
        loop {
            if self.pages >= TRACKER_MAX_PAGES {
                return Err(SourceError(
                    "too many new pages for one run, will continue in the next one".into(),
                ));
            }
            let Some(results) = self.fetch(page)?.filter(|r| !r.is_empty()) else {
                break;
            };
            let (known, oldest) = self.absorb(&results)?;
            let oldest = oldest.unwrap_or_default();
            head_oldest = Some(oldest.clone());
            head_last = page;
            fresh = fresh.saturating_add(results.len().saturating_sub(known));
            if oldest.as_str() < target {
                self.wm.insert("complete_back_to".into(), target.into());
                self.wm.remove("partial_back_to");
                break;
            }
            if let Some(stop) = &stop_at {
                if oldest < *stop {
                    break;
                }
            } else if newest_before.is_some() && known == results.len() {
                break; // a whole page of known issues: past everything new
            } else if newest_before.is_none() {
                self.wm.insert("partial_back_to".into(), oldest.into());
            }
            page = page.saturating_add(1);
        }
        self.wm.remove("resync_to");

        // Backfill: continue an unfinished window from where it stopped.
        if wm_str(&self.wm, "complete_back_to").is_none() && !self.issues.is_empty() {
            let mut edge = match wm_str(&self.wm, "partial_back_to") {
                Some(e) => e,
                None => {
                    let mut min: Option<&str> = None;
                    for i in self.issues.values() {
                        let c = created(i)?;
                        if min.is_none_or(|m| c < m) {
                            min = Some(c);
                        }
                    }
                    min.unwrap_or_default().to_string()
                }
            };
            let mut newer = 0u32;
            for i in self.issues.values() {
                if created(i)? >= edge.as_str() {
                    newer = newer.saturating_add(1);
                }
            }
            let mut page = (newer / 10).max(1);
            self.stage = Stage::Window;
            if self.reached.as_ref().is_none_or(|r| edge < *r) {
                self.reached = Some(edge.clone());
            }
            loop {
                if self.pages >= TRACKER_MAX_PAGES {
                    let shown: String = edge.chars().take(10).collect();
                    (self.walk.log)(format!(
                        "tracker: history fetched back to {shown}, the rest in the next run"
                    ));
                    break;
                }
                let Some(results) = self.fetch(page)?.filter(|r| !r.is_empty()) else {
                    self.wm.insert("complete_back_to".into(), target.into());
                    self.wm.remove("partial_back_to");
                    break;
                };
                let (_, oldest) = self.absorb(&results)?;
                let oldest = oldest.unwrap_or_default();
                if oldest < edge {
                    edge = oldest.clone();
                }
                self.wm
                    .insert("partial_back_to".into(), edge.as_str().into());
                if oldest.as_str() < target {
                    self.wm.insert("complete_back_to".into(), target.into());
                    self.wm.remove("partial_back_to");
                    break;
                }
                page = page.saturating_add(1);
            }
        }

        // Again: a part of the window, once the copy was whole before this
        // run. Its trouble (a 429, a page gone) costs only the freshness of
        // old issues, the copy stays as good as it was: logged, the source
        // is not failed, and the next run goes on from the same place.
        let reread_due = wm_str(&self.wm, "reread_at")
            .and_then(|t| crate::time::parse_iso(&t))
            .zip(crate::time::parse_iso(&self.now_s))
            .is_none_or(|(at, now)| {
                now.0.saturating_sub(at.0) >= REREAD_EVERY_HOURS.saturating_mul(3_600_000_000)
            });
        if whole_before && reread_due {
            match self.reread(head_oldest.as_deref(), head_last, fresh) {
                Ok(()) => {
                    self.wm.remove("reread_fails");
                    self.wm
                        .insert("reread_at".into(), self.now_s.as_str().into());
                }
                Err(e) => {
                    let fails = wm_count(&self.wm, "reread_fails").saturating_add(1);
                    self.wm.insert("reread_fails".into(), Value::from(fails));
                    (self.walk.log)(format!(
                        "tracker: reading older issues again stopped ({}), goes on in the next run",
                        e.0
                    ));
                }
            }
        }
        Ok(())
    }

    /// Reads up to [`TRACKER_REREAD_PAGES`] pages of the window again. A
    /// round starts below the pages the head just read and ends at the
    /// bottom of today's window; the next run starts the next round.
    ///
    /// Where a run stopped is kept as the next page (`reread_page`) and the
    /// oldest creation date of the page read last (`reread_back_to`, the
    /// edge). New issues push every page down: at least `fresh / 10` pages,
    /// so starting that much lower skips nothing. Issues that left the
    /// tracker push pages up: the first page is then older than issues of
    /// the copy that come after the edge, and the pages those fill are read
    /// first, all of them in one step back. After [`REREAD_TRIES`] runs in a
    /// row that failed, the page that fails is stepped over, so one bad page
    /// does not stop the rounds for good.
    fn reread(
        &mut self,
        head_oldest: Option<&str>,
        head_last: u32,
        fresh: usize,
    ) -> Result<(), SourceError> {
        let fails = wm_count(&self.wm, "reread_fails");
        let resume = wm_str(&self.wm, "reread_back_to").zip(
            u32::try_from(wm_count(&self.wm, "reread_page"))
                .ok()
                .filter(|p| *p > 0),
        );
        let shift = u32::try_from(fresh / 10).unwrap_or(u32::MAX);
        let (mut edge, mut page) = match resume {
            Some((e, p)) => (e, p.saturating_add(shift)),
            None => match head_oldest {
                Some(h) => (h.to_string(), head_last.saturating_add(1)),
                None => return Ok(()),
            },
        };
        // Issues that left the tracker stay in the copy: a run that starts
        // where the last one stepped back from checks the place no more,
        // or the same issues would send it back every run.
        let mut check_place =
            wm_str(&self.wm, "reread_stepped_from").as_deref() != Some(edge.as_str());
        self.wm.remove("reread_stepped_from");
        // After REREAD_TRIES runs in a row with trouble, the page that fails
        // in this one is stepped over (one page a run).
        let mut tolerate = fails >= REREAD_TRIES;
        self.stage = Stage::Again(0);
        let mut read = 0u32;
        while read < TRACKER_REREAD_PAGES && self.pages < TRACKER_MAX_PAGES {
            read = read.saturating_add(1);
            let got = match self.fetch(page) {
                Ok(Some(results)) if !results.is_empty() => {
                    self.absorb(&results).map(|(_, oldest)| Some(oldest))
                }
                Ok(_) => Ok(None),
                Err(e) => Err(e),
            };
            let oldest = match got {
                Ok(Some(oldest)) => oldest.unwrap_or_default(),
                Ok(None) => {
                    self.end_round();
                    return Ok(());
                }
                Err(e) if tolerate => {
                    tolerate = false;
                    check_place = false;
                    self.wm
                        .insert("reread_stepped_over".into(), self.now_s.as_str().into());
                    (self.walk.log)(format!(
                        "tracker: older issues failed {fails} runs in a row, page {page} stepped over ({})",
                        e.0
                    ));
                    page = page.saturating_add(1);
                    self.keep_place(&edge, page);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if check_place && page > 1 {
                // Issues of the copy between this page and the edge: pages
                // moved up, and that many issues are on the pages before.
                let newest = self.last_newest.clone().unwrap_or_default();
                let mut between = 0u32;
                for i in self.issues.values() {
                    let c = created(i)?;
                    if c > newest.as_str() && c < edge.as_str() {
                        between = between.saturating_add(1);
                    }
                }
                if between > 0 {
                    page = page.saturating_sub(between.div_ceil(10)).max(1);
                    check_place = false;
                    self.wm
                        .insert("reread_stepped_from".into(), edge.as_str().into());
                    self.keep_place(&edge, page);
                    continue;
                }
            }
            check_place = false;
            // The place reached: the oldest of the page read last (pages
            // read again above the edge after a step back move it up too).
            edge = oldest.clone();
            if oldest < self.window {
                self.end_round();
                return Ok(());
            }
            page = page.saturating_add(1);
            self.keep_place(&edge, page);
        }
        Ok(())
    }

    /// Where the next run goes on: the next page and the edge date.
    fn keep_place(&mut self, edge: &str, page: u32) {
        self.wm.insert("reread_back_to".into(), edge.into());
        self.wm
            .insert("reread_page".into(), Value::from(i64::from(page)));
    }

    fn end_round(&mut self) {
        self.wm.remove("reread_back_to");
        self.wm.remove("reread_page");
    }
}

/// Takes the map stored under `key` out of `cache` (its place stays), or
/// an empty one when there is none. Anything else there is a damaged copy.
fn take_map(cache: &mut Map, key: &str) -> Result<Map, SourceError> {
    match cache.get_mut(key) {
        None => {
            cache.insert(key.into(), Value::Null);
            Ok(Map::new())
        }
        Some(v @ Value::Object(_)) => match std::mem::replace(v, Value::Null) {
            Value::Object(m) => Ok(m),
            _ => Ok(Map::new()),
        },
        Some(_) => Err(SourceError("the local tracker copy is damaged".into())),
    }
}

/// Bring the local copy of tracker issues up to date; returns the pages
/// fetched. The caller saves `cache` whatever the outcome, an error
/// included.
///
/// The API has no "changed since": it is a newest-first list, 10 per page.
/// Two marks keep the walk honest:
/// - `resync_to`: set when a walk ends abnormally. The next walk must go
///   down to that date even through pages it already knows, otherwise a gap
///   left by an interrupted run would be hidden behind one fully-known page.
/// - `complete_back_to` / `partial_back_to`: how far back the copy is whole.
///   An interrupted backfill resumes from where it stopped instead of being
///   mistaken for done.
/// - `reread_back_to`, `reread_page`, `reread_fails`: how far down the
///   current round of reading the window again has come
///   (`TRACKER_REREAD_PAGES` a run), and how many runs in a row it failed.
pub fn sync_tracker(
    cache: &mut Map,
    backfill_days: i64,
    now: crate::time::Timestamp,
    walk: &mut Walk,
) -> Result<u32, SourceError> {
    let issues = take_map(cache, "issues")?;
    let wm = match take_map(cache, "watermark") {
        Ok(wm) => wm,
        Err(e) => {
            cache.insert("issues".into(), Value::Object(issues));
            return Err(e);
        }
    };
    let now_s = now.iso();
    let back = backfill_days.saturating_mul(86_400_000_000);
    let mut target = crate::time::Timestamp(now.0.saturating_sub(back)).iso();
    let mut st = State {
        issues,
        wm,
        pages: 0,
        last_len: 0,
        last_count: 0,
        last_newest: None,
        now_s,
        window: target.clone(),
        target: target.clone(),
        stage: Stage::New,
        reached: None,
        walk,
    };
    let result = (|| {
        if let Some(t) = wm_str(&st.wm, "target").filter(|t| *t < target) {
            target = t; // never shrink a window that was already asked for
        }
        if wm_str(&st.wm, "complete_back_to").is_some_and(|c| c > target)
            && let Some(c) = st.wm.remove("complete_back_to")
        {
            st.wm.insert("partial_back_to".into(), c);
        }
        st.wm.insert("target".into(), target.as_str().into());
        let mut newest: Option<String> = None;
        for i in st.issues.values() {
            let c = created(i)?;
            if newest.as_deref().is_none_or(|n| c > n) {
                newest = Some(c.to_string());
            }
        }
        let walked = st.walk(&target, newest.as_deref());
        if walked.is_err()
            && let Some(n) = &newest
            && !st.wm.contains_key("resync_to")
        {
            st.wm.insert("resync_to".into(), n.as_str().into());
        }
        walked
    })();
    let pages = st.pages;
    cache.insert("issues".into(), Value::Object(st.issues));
    cache.insert("watermark".into(), Value::Object(st.wm));
    cache.insert("schema".into(), Value::from(crate::kev::SCHEMA));
    result.map(|()| pages)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-11-29T12:00:00Z";
    const START: &str = "2026-08-31T12:00:00Z";

    #[test]
    fn the_window_shows_how_many_of_its_days_are_read() {
        assert_eq!(
            progress(Stage::Window, 1, None, START, NOW),
            format!("{} days, page 1", crate::display::progress_bar(0, 90))
        );
        assert_eq!(
            progress(Stage::Window, 40, Some("2026-10-30T08:00:00Z"), START, NOW),
            format!("{} days, page 40", crate::display::progress_bar(30, 90))
        );
        // An issue older than the start is the bottom: all of it.
        assert_eq!(
            progress(Stage::Window, 127, Some("2026-08-20T00:00:00Z"), START, NOW),
            format!("{} days, page 127", crate::display::progress_bar(90, 90))
        );
    }

    #[test]
    fn reading_again_counts_its_pages_and_new_issues_only_the_page() {
        assert_eq!(
            progress(Stage::Again(3), 52, None, START, NOW),
            format!("older issues again {}", crate::display::progress_bar(3, 10))
        );
        assert_eq!(
            progress(Stage::New, 2, None, START, NOW),
            "new issues, page 2\u{2026}"
        );
    }

    #[test]
    fn every_line_fits_the_step_line() {
        for s in [
            progress(Stage::Window, 160, Some("2026-09-01T00:00:00Z"), START, NOW),
            progress(Stage::Again(10), 160, None, START, NOW),
        ] {
            // Not cut: the name column takes 19 characters of the 80.
            assert!(19 + s.chars().count() <= 80, "{s}");
            assert!(crate::display::step_line("nixpkgs tracker", &s).ends_with(&s));
        }
    }
}
