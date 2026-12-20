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
use crate::time::{Timestamp, parse_iso};
use std::collections::BTreeSet;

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
        let candidate = (
            score,
            clean(text(m, "base_severity"), 12),
            clean(text(m, "vector_string"), 120),
        );
        // Keep the whole metric that can trigger the network rule. A
        // higher local score cannot erase it or supply the network score.
        let qualifies =
            |m: &(f64, String, String)| m.0 >= 9.0 && m.2.split('/').any(|s| s == "AV:N");
        if cvss
            .as_ref()
            .is_none_or(|c| (qualifies(&candidate), &candidate) > (qualifies(c), c))
        {
            cvss = Some(candidate);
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

/// Keep what matching needs. Most of a raw page is the maintainers.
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
    // One word such as `ISSUE_COMPLETED`, or null when it is not one.
    let state = gh
        .get("state")
        .and_then(Value::as_str)
        .filter(|s| is_state(s))
        .map_or(Value::Null, Value::from);
    let number = match gh.get("number") {
        Some(v @ Value::Bool(_)) => v.clone(),
        Some(v @ Value::Number(n)) if n.is_int() => v.clone(),
        _ => Value::Null,
    };
    let mut g = Map::new();
    g.insert("number".into(), number);
    g.insert("state".into(), state);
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

/// Keep a burst small even when a long absence or a rebuild takes several runs.
const MAX_PAGES: u32 = 10;
const PAGE_SIZE: i64 = 100;
pub const RECONCILE_DAYS: i64 = 30;
const DAY: i64 = 86_400_000_000;
const TRACKER_URL: &str = "https://tracker.security.nixos.org/api/v1/issues?expand=suggestions";

pub enum Progress {
    Complete(u32),
    More(u32),
}

pub struct Walk<'a> {
    pub get: &'a mut dyn FnMut(&str, &str) -> Result<crate::http::Resp, SourceError>,
    pub pause: &'a mut dyn FnMut(),
}

fn time(m: &Map, key: &str) -> Option<Timestamp> {
    m.get(key).and_then(Value::as_str).and_then(parse_iso)
}

/// A checkpoint always has a zone. Reformat it before putting it in a URL.
fn checkpoint(m: &Map, key: &str) -> Option<Timestamp> {
    time(m, key).filter(|t| text(m, key) == t.iso())
}

fn created(issue: &Value) -> Result<Timestamp, SourceError> {
    issue
        .as_object()
        .and_then(|m| time(m, "created"))
        .ok_or_else(|| SourceError("the local tracker copy is damaged".into()))
}

/// Only the first response dates the walk. Subtract the time spent waiting
/// for it, then overlap by a minute. The local write-to-commit gap was
/// 3–7 ms, but the server has no such bound, hence the periodic full walk.
fn next_checkpoint(
    date: Option<Timestamp>,
    elapsed: std::time::Duration,
) -> Result<Timestamp, SourceError> {
    let date =
        date.ok_or_else(|| SourceError("the tracker did not give a valid server time".into()))?;
    let wait = i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX);
    Ok(Timestamp(date.0.saturating_sub(
        wait.saturating_add(60).saturating_mul(1_000_000),
    )))
}

/// A walk keeps the same query and window until the last page. Only a
/// full walk needs the codes seen so far, to reconcile deletions at the end.
///
/// Between runs rows above the page boundary can move up and slide onto a
/// page already read. In a full walk new issues only arrive at the top, so
/// a count that did not shrink means no row moved up. A filtered walk also
/// gains older issues edited meanwhile, below the boundary: there a deletion
/// above it can hide behind the same count. So a filtered walk that goes on
/// in a later run reads the last page of the earlier run again and must find
/// that run's last issue on it or on the next page (`anchor`).
struct Cursor {
    page: u32,
    target: Timestamp,
    since: Option<Timestamp>,
    candidate: Option<Timestamp>,
    count: i64,
    reached: Option<Timestamp>,
    seen: BTreeSet<String>,
    anchor: Option<String>,
    last: Option<String>,
}

impl Cursor {
    fn resume(wm: &Map, target: Timestamp) -> Option<Self> {
        let pending = wm.get("pending")?.as_object()?;
        let edge = time(pending, "target")?;
        if target < edge {
            return None; // a wider window needs a fresh walk
        }
        let page = u32::try_from(pending.get("page")?.as_i64()?).ok()?;
        let count = pending.get("count")?.as_i64()?;
        if page < 2 || count <= offset(page) {
            return None;
        }
        let (since, seen) = match pending.get("seen") {
            Some(Value::Array(codes)) => {
                let seen = codes
                    .iter()
                    .map(|v| v.as_str().filter(|s| is_code(s)).map(String::from))
                    .collect::<Option<BTreeSet<_>>>()?;
                if seen.is_empty() {
                    return None;
                }
                (None, seen)
            }
            None => (Some(checkpoint(wm, "changed_since")?), BTreeSet::new()),
            _ => return None,
        };
        let (page, anchor) = if since.is_some() {
            let anchor = pending
                .get("anchor")
                .and_then(Value::as_str)
                .filter(|s| is_code(s))?;
            (page.saturating_sub(1), Some(anchor.to_string()))
        } else {
            (page, None)
        };
        Some(Self {
            page,
            target: edge,
            since,
            seen,
            count,
            candidate: Some(checkpoint(pending, "candidate")?),
            reached: Some(time(pending, "reached")?),
            anchor,
            last: None,
        })
    }

    fn save(self, wm: &mut Map) {
        let (Some(candidate), Some(reached)) = (self.candidate, self.reached) else {
            return;
        };
        let mut p = Map::new();
        p.insert("page".into(), i64::from(self.page).into());
        p.insert("count".into(), self.count.into());
        p.insert("target".into(), self.target.iso().into());
        p.insert("reached".into(), reached.iso().into());
        p.insert("candidate".into(), candidate.iso().into());
        if self.since.is_none() {
            p.insert(
                "seen".into(),
                Value::Array(self.seen.into_iter().map(Value::from).collect()),
            );
        } else {
            // An anchor not found yet still marks where the earlier run stopped.
            let Some(anchor) = self.anchor.or(self.last) else {
                return;
            };
            p.insert("anchor".into(), anchor.into());
        }
        wm.insert("pending".into(), Value::Object(p));
    }

    fn url(&self) -> String {
        let mut url = format!("{TRACKER_URL}&page_size={PAGE_SIZE}&page={}", self.page);
        if let Some(since) = self.since {
            url.push_str("&changed_since=");
            url.push_str(&since.iso().replace(':', "%3A"));
        }
        url
    }

    fn progress(&self, now: Timestamp) -> String {
        if self.since.is_some() {
            return format!("changed issues, page {}…", self.page);
        }
        let days =
            |t: Timestamp| usize::try_from(now.0.saturating_sub(t.0).div_euclid(DAY)).unwrap_or(0);
        let total = days(self.target);
        let done = self.reached.map_or(0, days).min(total);
        format!(
            "{} days, page {}",
            crate::display::progress_bar(done, total),
            self.page
        )
    }

    /// New issues outside the window are skipped. A delta can also
    /// correct an issue retained from a previous window.
    fn absorb(
        &mut self,
        results: &[Value],
        issues: &mut Map,
        now: Timestamp,
        oldest: Timestamp,
    ) -> Result<bool, SourceError> {
        let mut page = Vec::new();
        let mut bottom = false;
        let now_s = now.iso();
        for it in results {
            let at = it
                .as_object()
                .and_then(|m| time(m, "created_at"))
                .ok_or_else(|| format_changed("an issue without a creation date"))?;
            if at < oldest {
                bottom = true;
                break;
            }
            page.push((at, trim_issue(it, &now_s)?));
        }
        if self.page == 1 && self.since.is_none() {
            check_newest(page.first().map(|(at, _)| *at), now)?;
        }
        for (at, mut t) in page {
            let code = t
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            // An issue that came without suggestions (the field missing,
            // null, empty, or none of them readable) keeps the ones known.
            let has = |v: &Value| {
                v.get("sug")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            };
            if !has(&t)
                && let Some(old) = issues.get(&code).filter(|o| has(o))
                && let (Some(sug), Some(m)) = (old.get("sug").cloned(), t.as_object_mut())
            {
                m.insert("sug".into(), sug);
            }
            if self.since.is_none() {
                self.seen.insert(code.clone());
            }
            if self.anchor.as_ref() == Some(&code) {
                self.anchor = None;
            }
            self.last = Some(code.clone());
            self.reached = Some(at);
            if at < self.target && !issues.contains_key(&code) {
                continue;
            }
            issues.insert(code, t);
        }
        Ok(bottom)
    }

    fn read(
        &mut self,
        issues: &mut Map,
        now: Timestamp,
        walk: &mut Walk,
    ) -> Result<Progress, SourceError> {
        let oldest = if self.since.is_some() {
            issues
                .values()
                .filter_map(|it| created(it).ok())
                .min()
                .unwrap_or(self.target)
                .min(self.target)
        } else {
            self.target
        };
        for read in 1..=MAX_PAGES {
            if read > 1 {
                (walk.pause)();
            }
            let start = std::time::Instant::now();
            let response = (walk.get)(&self.url(), &self.progress(now))?;
            let elapsed = start.elapsed();
            match response.status {
                200 => (),
                429 => return Err(SourceError("the tracker asks to wait (429)".into())),
                status => {
                    if status == 404 {
                        self.page = 1; // the list may have shrunk since the last run
                    }
                    return Err(SourceError(format!("the tracker answered {status}")));
                }
            }
            if self.page == 1 && self.candidate.is_none() {
                self.candidate = Some(next_checkpoint(response.date, elapsed)?);
            }
            let data = crate::http::json_body(&response.data)?;
            let data = data
                .as_object()
                .ok_or_else(|| format_changed("tracker page"))?;
            let count = data
                .get("count")
                .and_then(Value::as_i64)
                .filter(|n| *n >= 0)
                .ok_or_else(|| format_changed("tracker count"))?;
            let results = data
                .get("results")
                .and_then(Value::as_array)
                .ok_or_else(|| format_changed("tracker results"))?;
            let left = count.saturating_sub(offset(self.page));
            if count < self.count
                || left < 0
                || i64::try_from(results.len()).ok() != Some(left.min(PAGE_SIZE))
            {
                // Rows can move up after a deletion. Restart from the same
                // checkpoint before trusting absences or advancing it.
                self.page = 1;
                return Err(SourceError(
                    "the tracker list changed while reading it, will start again".into(),
                ));
            }
            let bottom = self.absorb(results, issues, now, oldest)?;
            if self.anchor.is_some() && (read >= 2 || bottom || left <= PAGE_SIZE) {
                // The earlier run's last issue is gone or moved further
                // than a page: rows may have slid past the boundary.
                self.page = 1;
                return Err(SourceError(
                    "the tracker list changed while reading it, will start again".into(),
                ));
            }
            if bottom || left <= PAGE_SIZE {
                return Ok(Progress::Complete(read));
            }
            self.count = count;
            self.page = self.page.saturating_add(1);
        }
        Ok(Progress::More(MAX_PAGES))
    }

    fn finish(self, issues: &mut Map, wm: &mut Map, now: Timestamp) -> Result<(), SourceError> {
        let candidate = self
            .candidate
            .ok_or_else(|| SourceError("missing tracker time".into()))?;
        let newest = issues.values().filter_map(|it| created(it).ok()).max();
        check_newest(newest, now)?;
        if self.since.is_none() {
            // Older history was outside this walk. Its absence says nothing.
            let gone: Vec<_> = issues
                .iter()
                .filter(|(code, it)| {
                    !self.seen.contains(*code) && created(it).is_ok_and(|t| t >= self.target)
                })
                .map(|(code, _)| code.to_string())
                .collect();
            for code in gone {
                issues.remove(&code);
            }
            *wm = Map::new(); // also retire the old unfiltered walk's marks
            wm.insert("full_at".into(), now.iso().into());
        }
        wm.insert("changed_since".into(), candidate.iso().into());
        wm.insert("complete_back_to".into(), self.target.iso().into());
        Ok(())
    }
}

fn offset(page: u32) -> i64 {
    i64::from(page.saturating_sub(1)).saturating_mul(PAGE_SIZE)
}

fn check_newest(newest: Option<Timestamp>, now: Timestamp) -> Result<(), SourceError> {
    let Some(at) = newest else {
        return Err(SourceError(
            "the tracker answered with an empty list".into(),
        ));
    };
    if now.0.saturating_sub(at.0).div_euclid(DAY) > 14 {
        return Err(SourceError(format!(
            "the newest tracker issue is from {}, the feed has stalled",
            first(&at.iso(), 10)
        )));
    }
    Ok(())
}

/// The caller atomically saves issues and watermark together, even on
/// failure. A pending walk advances only its page, never changed_since.
pub fn sync_tracker(
    cache: &mut Map,
    target: Timestamp,
    now: Timestamp,
    reconcile_days: i64,
    walk: &mut Walk,
) -> Result<Progress, SourceError> {
    let mut wm = match cache.remove("watermark") {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let mut issues = match cache.remove("issues") {
        Some(Value::Object(m)) if !m.is_empty() && m.values().all(|it| created(it).is_ok()) => m,
        _ => {
            wm = Map::new();
            Map::new()
        }
    };
    let mut cursor = Cursor::resume(&wm, target).unwrap_or_else(|| {
        let full = wm.contains_key("pending")
            || time(&wm, "complete_back_to").is_none_or(|edge| edge > target)
            || time(&wm, "full_at").is_none_or(|t| {
                t > now || now.0.saturating_sub(t.0) >= reconcile_days.saturating_mul(DAY)
            });
        Cursor {
            page: 1,
            target,
            count: 0,
            reached: None,
            candidate: None,
            seen: BTreeSet::new(),
            anchor: None,
            last: None,
            since: if full {
                None
            } else {
                checkpoint(&wm, "changed_since")
            },
        }
    });
    wm.remove("pending");
    let result = match cursor.read(&mut issues, now, walk) {
        Ok(Progress::Complete(pages)) => cursor
            .finish(&mut issues, &mut wm, now)
            .map(|()| Progress::Complete(pages)),
        partial => {
            if cursor.page > 1 {
                cursor.save(&mut wm);
            }
            partial
        }
    };
    cache.insert("issues".into(), Value::Object(issues));
    cache.insert("watermark".into(), Value::Object(wm));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-11-29T12:00:00Z";

    #[test]
    fn the_first_request_and_commit_overlap_both_count() {
        let date = parse_iso(NOW);
        assert_eq!(
            next_checkpoint(date, std::time::Duration::from_secs(75)).ok(),
            parse_iso("2026-11-29T11:57:45Z")
        );
    }

    #[test]
    fn only_requests_after_the_first_are_paced() -> Result<(), &'static str> {
        let now = parse_iso(NOW).ok_or("invalid test date")?;
        let mut calls = Vec::new();
        let mut pauses = 0;
        let mut get = |url: &str, shown: &str| {
            assert!(crate::http::url_allowed(url));
            assert!(crate::display::step_line("nixpkgs tracker", shown).ends_with(shown));
            calls.push(shown.to_string());
            let row = format!(r#"{{"code":"NIXPKGS-2026-1","created_at":"{NOW}"}}"#);
            let rows = vec![row; if calls.len() % 2 == 1 { 100 } else { 1 }].join(",");
            Ok(crate::http::Resp {
                status: 200,
                date: Some(now),
                data: format!(r#"{{"count":101,"results":[{rows}]}}"#).into_bytes(),
                ..crate::http::Resp::default()
            })
        };
        let mut pause = || pauses += 1;
        let mut walk = Walk {
            get: &mut get,
            pause: &mut pause,
        };
        let target = Timestamp(now.0.saturating_sub(90 * DAY));
        let mut cache = Map::new();
        assert!(matches!(
            sync_tracker(&mut cache, target, now, 30, &mut walk),
            Ok(Progress::Complete(2))
        ));
        assert!(matches!(
            sync_tracker(&mut cache, target, now, 30, &mut walk),
            Ok(Progress::Complete(2))
        ));
        assert_eq!(
            calls.first(),
            Some(&format!(
                "{} days, page 1",
                crate::display::progress_bar(0, 90)
            ))
        );
        assert_eq!(
            calls.last().map(String::as_str),
            Some("changed issues, page 2…")
        );
        assert_eq!(pauses, 2);
        Ok(())
    }

    #[test]
    fn the_github_state_is_one_word() {
        let state = |raw: &str| {
            let text = format!(
                r#"{{"code":"NIXPKGS-2026-1","created_at":"{NOW}","suggestions":[],"github_issue":{{"number":1,"state":{raw}}}}}"#
            );
            let issue = crate::json::parse(text.as_bytes()).ok();
            let trimmed = issue.and_then(|i| trim_issue(&i, NOW).ok());
            trimmed
                .and_then(|t| t.get("gh").and_then(|g| g.get("state")).cloned())
                .unwrap_or_else(|| Value::from("not trimmed"))
        };
        assert_eq!(
            state(r#""ISSUE_COMPLETED""#),
            Value::from("ISSUE_COMPLETED")
        );
        // What this tool once expected, and words that are no state.
        assert_eq!(state(r#"["OPENED"]"#), Value::Null);
        assert_eq!(state(r#""closed""#), Value::Null);
        assert_eq!(state(r#""ISSUE_COMPLETED\n""#), Value::Null);
        assert_eq!(state("null"), Value::Null);
    }
}
