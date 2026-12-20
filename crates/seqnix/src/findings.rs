//! The findings history: candidates merged into it, findings that are no
//! longer found closed (only when their source could really look), and the
//! notifications.
//!
//! The history is this tool's own file. A finding of the wrong shape is
//! refused as damaged (also `events` that is a text, an `id` that is a
//! number). The texts that go into a notification are checked without
//! Python's `$` taking a final newline (a newline in a notification is not
//! wanted). nix-store output that is not UTF-8 is read with replacement
//! characters, and a nix-store that cannot be started is "could not say":
//! neither stops the run.

use crate::SourceError;
use crate::inventory::{Inventory, Seen, exposure, users_basis, users_of};
use crate::json::{Map, Value};
use crate::kev::{SCHEMA, is_cve};
use crate::matching::{Cands, LEVELS, rank};
use crate::time::{Timestamp, count, parse_iso};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

pub const REMIND_CRITICAL_DAYS: i64 = 7;
pub const STALE_DAYS: i64 = 3;
const DAY_MICROS: i64 = 86_400_000_000;
const STALE_MICROS: i64 = STALE_DAYS * DAY_MICROS;
/// A finding back after this long closed is told again.
const TOLD_AGAIN_AFTER_MICROS: i64 = DAY_MICROS;

const HISTORY: &str = "the findings history";

fn damaged() -> SourceError {
    SourceError(format!("the local copy of {HISTORY} is damaged"))
}

/// `LEVEL_WORD`: the level as people see it (the history, the "Level:"
/// line, the report, the choices of `--min-level`). The ids `watch` and `info`
/// stay in the files and in the code, like `resolved` for "closed": an
/// ignore stores the level it was made at (`ignore.json`) and holds while
/// the finding's level is not above it, so a renamed id would rank as no
/// level and every ignore would stop holding. Shown as "medium" and "low".
pub fn level_word(level: &str) -> Option<&'static str> {
    match level {
        "critical" => Some("critical"),
        "high" => Some("high"),
        "watch" => Some("medium"),
        "info" => Some("low"),
        _ => None,
    }
}

/// The level id of a word people see: the other direction of [`level_word`].
/// None for anything else, the old words "watch" and "info" included.
pub fn level_id(word: &str) -> Option<&'static str> {
    LEVELS
        .iter()
        .copied()
        .find(|id| level_word(id) == Some(word))
}

/// [`rank`] of any stored value: -1 for what is not a level.
fn rank_of(v: Option<&Value>) -> i32 {
    v.and_then(Value::as_str).map_or(-1, rank)
}

fn req<'a>(m: &'a Map, key: &str) -> Result<&'a Value, SourceError> {
    m.get(key).ok_or_else(damaged)
}

/// open | resolved | ignored. An ignore stops holding once the finding
/// gets worse, and belongs to a finding key, not to an `SQ-` number (they
/// are handed out again if the history file is ever recreated).
pub fn effective_state(f: &Map, ignores: &Map) -> Result<&'static str, SourceError> {
    if req(f, "state")?.as_str() == Some("resolved") {
        return Ok("resolved");
    }
    let id = req(f, "id")?;
    let ig = match id {
        Value::String(s) => ignores.get(s),
        Value::Array(_) | Value::Object(_) => return Err(damaged()),
        // A number or null as a key: no ignore file has one.
        _ => None,
    };
    if let Some(Value::Object(ig)) = ig
        && ig.get("key").unwrap_or(&Value::Null) == req(f, "key")?
    {
        let allowed = match ig.get("level") {
            None => rank("critical"),
            v => rank_of(v),
        };
        if rank_of(Some(req(f, "level")?)) <= allowed {
            return Ok("ignored");
        }
    }
    Ok("open")
}

/// Event texts of the history that the report reads back (report.rs
/// `history_event`): a finding back after it was closed, and the four
/// reasons a finding is closed.
pub const FOUND_AGAIN: &str = "found again";
pub const CLOSED_BY_RECORD: &str = "the CVE record says the installed version is not affected";
pub const CLOSED_STILL_INSTALLED: &str = "no longer matched (the installed version is the same)";
pub const CLOSED_GONE: &str = "no longer found (package updated or removed)";
/// Its source was switched off in the settings (the NVD for name matches):
/// not looked at on purpose, so nothing about the package is claimed.
pub const CLOSED_SWITCHED_OFF: &str = "the source that found it was switched off in the settings";

fn event(at: &str, text: String) -> Value {
    let mut e = Map::new();
    e.insert("at".into(), at.into());
    e.insert("text".into(), text.into());
    Value::Object(e)
}

fn push_event(f: &mut Map, at: &str, text: String) -> Result<(), SourceError> {
    match f.get_mut("events") {
        Some(Value::Array(events)) => {
            events.push(event(at, text));
            Ok(())
        }
        _ => Err(damaged()),
    }
}

/// `f"SQ-{n:04d}"`.
fn finding_id(n: i64) -> String {
    if n < 0 {
        format!("SQ--{:03}", n.unsigned_abs())
    } else {
        format!("SQ-{n:04}")
    }
}

/// What a source may close: findings of a source that could not really
/// look stay as they are.
pub type CanResolve = HashMap<String, bool>;

/// The fields a candidate brings into its finding.
const COPIED: [&str; 16] = [
    "source",
    "type",
    "level",
    "pname",
    "title",
    "installed",
    "cves",
    "confidence",
    "exposure",
    "refs",
    "fix",
    "attrs",
    "family",
    "members",
    "baseline",
    "kernel_fixed",
];

/// Merge the candidates of a check into the history.
#[allow(clippy::too_many_arguments)]
pub fn merge_findings(
    store: &mut Map,
    cands: &Cands,
    can_resolve: &CanResolve,
    held: &BTreeSet<String>,
    now_s: &str,
    inv: &Inventory,
    tops: &BTreeMap<String, Vec<String>>,
    roots_present: &[String],
    seen: &mut Seen,
    closed_by_record: &BTreeSet<String>,
    switched_off: &BTreeSet<String>,
    asking: &mut dyn FnMut(usize, usize),
) -> Result<(), SourceError> {
    if !store.contains_key("findings") {
        store.insert("findings".into(), Value::Object(Map::new()));
    }
    let has_next = roots_present.iter().any(|r| r == "next");
    let roots_value = Value::Array(roots_present.iter().map(|r| r.as_str().into()).collect());
    let total = cands.len();
    for (done, (key, c)) in cands.iter().enumerate() {
        if held.contains(key) {
            // Kept as it was: still a candidate, so the closing pass leaves
            // it alone too.
            continue;
        }
        let level = c
            .data
            .get("level")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let word = level_word(level).ok_or_else(damaged)?;
        let exists = match store.get("findings") {
            Some(Value::Object(fs)) => fs.get(key).is_some_and(|f| !f.is_null()),
            _ => return Err(damaged()),
        };
        if !exists {
            let next = match store.get("next_id") {
                None => 1,
                Some(Value::Bool(b)) => i64::from(*b),
                Some(v) => v
                    .as_i64()
                    .filter(|_| v.as_number().is_some_and(|n| n.is_int()))
                    .ok_or_else(damaged)?,
            };
            let mut f = Map::new();
            f.insert("id".into(), finding_id(next).into());
            f.insert("key".into(), key.into());
            f.insert("state".into(), "open".into());
            f.insert("first_seen".into(), now_s.into());
            f.insert(
                "events".into(),
                Value::from(vec![event(now_s, format!("found, level: {word}"))]),
            );
            f.insert("notified_level".into(), Value::Null);
            f.insert("notified_at".into(), Value::Null);
            // From when on being told counts: a user of the system service
            // keeps what was told in a file of their own (shared.rs).
            f.insert("episode".into(), now_s.into());
            if let Some(Value::Object(fs)) = store.get_mut("findings") {
                fs.insert(key.to_string(), Value::Object(f));
            }
            store.insert(
                "next_id".into(),
                Value::from(next.checked_add(1).ok_or_else(damaged)?),
            );
        }
        let Some(Value::Object(fs)) = store.get_mut("findings") else {
            return Err(damaged());
        };
        let f = fs
            .get_mut(key)
            .and_then(Value::as_object_mut)
            .ok_or_else(damaged)?;
        if exists {
            seed_kev(f);
            if req(f, "state")?.as_str() == Some("resolved") {
                // Closed for a day or more, it is told afresh: the reader
                // took the closing as the end of it. Back within a day (a
                // run that missed it), it is not told twice.
                let closed = f
                    .get("resolved_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso);
                let now = parse_iso(now_s);
                // Closed only because its source was switched off: switched
                // on again, it was told before and is not news.
                let by_switch = f
                    .get("events")
                    .and_then(Value::as_array)
                    .and_then(|e| e.last())
                    .and_then(|e| e.get("text"))
                    .and_then(Value::as_str)
                    == Some(CLOSED_SWITCHED_OFF);
                if let (Some(c), Some(n)) = (closed, now)
                    && n.0.saturating_sub(c.0) >= TOLD_AGAIN_AFTER_MICROS
                    && !by_switch
                {
                    f.insert("notified_level".into(), Value::Null);
                    f.insert("notified_at".into(), Value::Null);
                    f.remove("notified_kev");
                    f.insert("episode".into(), now_s.into());
                }
                f.insert("state".into(), "open".into());
                f.insert("resolved_at".into(), Value::Null);
                push_event(f, now_s, FOUND_AGAIN.into())?;
            }
            let old = f.get("level");
            if old.and_then(Value::as_str) != Some(level) {
                let raised = rank(level) > rank_of(old);
                let was = match old {
                    Some(Value::String(s)) => level_word(s),
                    Some(Value::Array(_) | Value::Object(_)) => return Err(damaged()),
                    _ => None,
                };
                // Without a readable level before, "raised" or "lowered"
                // would be a guess: the level is said to be set.
                let text = match was {
                    Some(was) => format!(
                        "level {}: {was} \u{2192} {word}",
                        if raised { "raised" } else { "lowered" }
                    ),
                    None => format!("level set: {word}"),
                };
                push_event(f, now_s, text)?;
            }
        }
        for k in COPIED {
            if let Some(v) = c.data.get(k) {
                f.insert(k.to_string(), v.clone());
            }
        }
        // What the newest release and the release N days old hold
        // (delayed.rs): only while the update wait is on, so a candidate
        // without it takes it away. So are the pinned releases (pins.rs):
        // only while a lock is read.
        for k in ["releases", "pins"] {
            match c.data.get(k) {
                Some(v) => f.insert(k.into(), v.clone()),
                None => {
                    f.remove(k);
                }
            }
        }
        f.insert("last_seen".into(), now_s.into());
        f.insert("roots_present".into(), roots_value.clone());
        let installed = req(f, "installed")?.as_array().ok_or_else(damaged)?;
        let mut live: Vec<&Map> = Vec::new();
        for i in installed {
            let i = i.as_object().ok_or_else(damaged)?;
            if req(i, "verdict")?.as_str() != Some("unaffected") {
                live.push(i);
            }
        }
        let mut roots: BTreeSet<&str> = BTreeSet::new();
        for i in &live {
            for r in req(i, "roots")?.as_array().ok_or_else(damaged)? {
                roots.insert(r.as_str().ok_or_else(damaged)?);
            }
        }
        let have: BTreeSet<String> = live
            .iter()
            .filter_map(|i| i.get("version").and_then(Value::as_str).map(str::to_string))
            .collect();
        let mut paths: BTreeSet<String> = BTreeSet::new();
        let fpname = req(f, "pname")?.as_str().ok_or_else(damaged)?.to_string();
        for i in &live {
            let pn = i
                .get("pname")
                .filter(|p| p.truthy())
                .map_or(Some(fpname.as_str()), Value::as_str)
                .ok_or_else(damaged)?;
            let ver = req(i, "version")?.as_str().ok_or_else(damaged)?;
            if let Some(slot) = inv.get(pn).and_then(|vs| vs.get(ver)) {
                paths.extend(slot.paths.iter().cloned());
            }
        }
        // "current" is fixed but the booted system is not: a reboot finishes it.
        let needs_reboot = roots.contains("booted") && !roots.contains("current");
        // A boot-only rebuild made a generation without it, but it is not active yet.
        let built_fixed = roots.contains("current") && !roots.contains("next") && has_next;
        f.insert("needs_reboot".into(), needs_reboot.into());
        f.insert("built_fixed".into(), built_fixed.into());
        if let Some(Value::Array(events)) = f.get_mut("events") {
            let cut = events.len().saturating_sub(30);
            events.drain(..cut);
        } else {
            return Err(damaged());
        }
        let frank = rank_of(f.get("level"));
        let source = f
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if frank >= rank("high") && source == "tracker" {
            let affects = |v: &str| have.contains(v) || c.affects(v);
            let e = exposure(&fpname, &affects, seen).unwrap_or(Value::Null);
            f.insert("exposure".into(), e);
        } else {
            // Computed for an earlier, higher level: stale by now.
            f.remove("exposure");
        }
        if frank >= rank("watch") && matches!(source.as_str(), "tracker" | "name-match") {
            // Users per installed version (the unaffected ones too, the
            // report can show them), and `users`, the programs behind the
            // affected and unknown versions together. The services (`services`,
            // `version_services`) alike. Asked again only when
            // what they depend on changed (`users_basis`): a list asked for
            // once, when the finding appeared, went stale with the first
            // update.
            let mut rows: Vec<(String, String, BTreeSet<String>)> = Vec::new();
            let mut row_keys: Vec<String> = Vec::new();
            let mut all_paths: BTreeSet<String> = BTreeSet::new();
            for i in req(f, "installed")?.as_array().ok_or_else(damaged)? {
                let i = i.as_object().ok_or_else(damaged)?;
                let pn = i
                    .get("pname")
                    .filter(|p| p.truthy())
                    .map_or(Some(fpname.as_str()), Value::as_str)
                    .ok_or_else(damaged)?
                    .to_string();
                let ver = req(i, "version")?.as_str().ok_or_else(damaged)?.to_string();
                let p = inv
                    .get(&pn)
                    .and_then(|vs| vs.get(&ver))
                    .map(|slot| slot.paths.clone())
                    .unwrap_or_default();
                all_paths.extend(p.iter().cloned());
                let verdict = req(i, "verdict")?.as_str().ok_or_else(damaged)?;
                row_keys.push(format!("{pn} {ver} {verdict}"));
                rows.push((pn, ver, p));
            }
            // The finding's own name decides what users_of leaves out.
            row_keys.push(format!("finding {fpname}"));
            let basis = users_basis(tops, &all_paths, &row_keys);
            let kept = f.get("users_basis").and_then(Value::as_str) == Some(basis.as_str())
                && f.get("users").is_some_and(crate::display::users_value_ok)
                && f.get("services")
                    .is_some_and(crate::display::services_value_ok)
                && [
                    (
                        "version_users",
                        crate::display::users_value_ok as fn(&Value) -> bool,
                    ),
                    ("version_services", crate::display::services_value_ok),
                ]
                .iter()
                .all(|(field, ok)| {
                    f.get(field).and_then(Value::as_object).is_some_and(|by| {
                        rows.iter()
                            .all(|(pn, ver, _)| by.get(&format!("{pn} {ver}")).is_some_and(ok))
                    })
                });
            if !kept {
                // The slow part of a check after a system update: nix-store
                // is asked about every finding again.
                asking(done, total);
                // A null from a nix-store that failed is no answer: without a
                // stored basis the next check asks again.
                let mut failed = false;
                let mut ask = |p: &BTreeSet<String>, name: &str, seen: &mut Seen| {
                    if p.is_empty() {
                        return (Value::Null, Value::Null);
                    }
                    let u = users_of(p, tops, name, seen);
                    failed |= u.0.is_null();
                    u
                };
                let (users, services) = ask(&paths, &fpname, seen);
                let mut by = Map::new();
                let mut by_services = Map::new();
                for (pn, ver, p) in &rows {
                    let (u, s) = ask(p, pn, seen);
                    by.insert(format!("{pn} {ver}"), u);
                    by_services.insert(format!("{pn} {ver}"), s);
                }
                f.insert("users".into(), users);
                f.insert("services".into(), services);
                f.insert("version_users".into(), Value::Object(by));
                f.insert("version_services".into(), Value::Object(by_services));
                if failed {
                    f.remove("users_basis");
                } else {
                    f.insert("users_basis".into(), basis.into());
                }
            }
        } else {
            // Not asked at this level or for this source: an older answer
            // would be shown as if it were current.
            f.remove("version_users");
            f.remove("version_services");
            f.remove("users_basis");
        }
    }
    let Some(Value::Object(fs)) = store.get_mut("findings") else {
        return Err(damaged());
    };
    let keys: Vec<String> = fs.iter().map(|(k, _)| k.to_string()).collect();
    for key in keys {
        let Some(f) = fs.get_mut(&key) else {
            continue;
        };
        let f = f.as_object_mut().ok_or_else(damaged)?;
        if req(f, "state")?.as_str() != Some("open") || cands.contains_key(&key) {
            continue;
        }
        let source = match f.get("source") {
            Some(Value::String(s)) => Some(s.as_str()),
            Some(Value::Array(_) | Value::Object(_)) => return Err(damaged()),
            _ => None,
        };
        if source
            .and_then(|s| can_resolve.get(s))
            .copied()
            .unwrap_or(false)
        {
            let by_switch = source.is_some_and(|s| switched_off.contains(s));
            f.insert("state".into(), "resolved".into());
            f.insert("resolved_at".into(), now_s.into());
            // "Updated or removed" only when it was: a version that is still
            // installed and no longer matched is said so.
            let fpname = f.get("pname").and_then(Value::as_str).unwrap_or_default();
            let still = f
                .get("installed")
                .and_then(Value::as_array)
                .unwrap_or_default()
                .iter()
                .filter(|i| i.get("verdict").and_then(Value::as_str) != Some("unaffected"))
                .any(|i| {
                    let pn = i
                        .get("pname")
                        .and_then(Value::as_str)
                        .filter(|p| !p.is_empty())
                        .unwrap_or(fpname);
                    i.get("version")
                        .and_then(Value::as_str)
                        .is_some_and(|v| inv.get(pn).is_some_and(|vs| vs.contains_key(v)))
                });
            let why = if by_switch {
                CLOSED_SWITCHED_OFF
            } else if closed_by_record.contains(&key) {
                CLOSED_BY_RECORD
            } else if still {
                CLOSED_STILL_INSTALLED
            } else {
                CLOSED_GONE
            };
            push_event(f, now_s, why.into())?;
        }
    }
    store.insert("schema".into(), Value::from(SCHEMA));
    Ok(())
}

/// `^[a-z0-9][a-z0-9._+\-]{0,80}$`, no final newline.
fn pname_ok(p: &str) -> bool {
    let mut chars = p.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && p.len() <= 81
        && chars.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '+' | '-')
        })
}

/// `^[A-Za-z0-9._+\-~]{1,60}$`, no final newline.
fn version_ok(v: &str) -> bool {
    (1..=60).contains(&v.len())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '~'))
}

fn text_of(v: &Value) -> Result<String, SourceError> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Null => Ok("None".into()),
        Value::Bool(b) => Ok(if *b { "True" } else { "False" }.into()),
        Value::Number(n) => Ok(n.to_json()),
        _ => Err(damaged()),
    }
}

fn kev_ids(f: &Map) -> BTreeSet<&str> {
    f.get("cves")
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter(|c| c.get("kev").is_some_and(Value::truthy))
        .filter_map(|c| c.get("id")?.as_str().filter(|s| is_cve(s)))
        .collect()
}

/// Upgrade a pre-existing delivery record before overwriting the CVEs.
pub(crate) fn seed_kev(f: &mut Map) {
    if f.get("notified_level").is_some_and(Value::truthy) && !f.contains_key("notified_kev") {
        f.insert(
            "notified_kev".into(),
            Value::Array(kev_ids(f).into_iter().map(Value::from).collect()),
        );
    }
}

fn new_kev(f: &Map) -> Option<&str> {
    let told = f.get("notified_kev")?.as_array()?;
    kev_ids(f)
        .into_iter()
        .find(|id| !told.iter().any(|v| v.as_str() == Some(id)))
}

/// One line of a notification: only tool-generated text (an id, a store
/// name checked against a strict character set, CVE ids). Feed text never
/// goes into a notification.
pub fn notification_line(f: &Map) -> Result<String, SourceError> {
    let mut cves: Vec<&str> = Vec::new();
    for c in req(f, "cves")?.as_array().ok_or_else(damaged)? {
        let id = c.get("id").and_then(Value::as_str).ok_or_else(damaged)?;
        if is_cve(id) {
            cves.push(id);
        }
    }
    let fresh = new_kev(f);
    let first = fresh.or_else(|| cves.first().copied()).unwrap_or("?");
    let id = text_of(req(f, "id")?)?;
    if req(f, "source")?.as_str() == Some("kev-family") {
        let mut members: Vec<&str> = Vec::new();
        for m in f
            .get("members")
            .map_or(Some(&[][..]), Value::as_array)
            .ok_or_else(damaged)?
        {
            let m = m.as_str().ok_or_else(damaged)?;
            if pname_ok(m) {
                members.push(m);
            }
        }
        let shown: Vec<&str> = members.into_iter().take(5).collect();
        // The label is one of ours (FAMILIES) or a store name, never feed text.
        return Ok(format!(
            "{id} {}: {first} (KEV), check: {}",
            text_of(req(f, "family")?)?,
            shown.join(", ")
        ));
    }
    let pn = req(f, "pname")?.as_str().ok_or_else(damaged)?;
    let pn = if pname_ok(pn) { pn } else { "package" };
    let trigger = req(f, "cves")?
        .as_array()
        .unwrap_or_default()
        .iter()
        .find(|c| c.get("id").and_then(Value::as_str) == Some(first));
    let versions = trigger
        .and_then(|c| c.get("versions"))
        .and_then(Value::as_array);
    let mut vers: BTreeSet<&str> = BTreeSet::new();
    for i in req(f, "installed")?.as_array().ok_or_else(damaged)? {
        let i = i.as_object().ok_or_else(damaged)?;
        if req(i, "verdict")?.as_str() == Some("unaffected") {
            continue;
        }
        let v = req(i, "version")?.as_str().ok_or_else(damaged)?;
        if version_ok(v) && versions.is_none_or(|vs| vs.iter().any(|x| x.as_str() == Some(v))) {
            vers.insert(v);
        }
    }
    let ftype = req(f, "type")?.as_str().unwrap_or_default();
    let in_kev = trigger
        .and_then(|c| c.get("kev"))
        .is_some_and(Value::truthy);
    let tag = match ftype {
        _ if fresh.is_some() => "KEV",
        "malicious" => "malicious code",
        "malicious-unconfirmed" => "possible malicious code",
        _ if in_kev => "KEV",
        "likely" => "EPSS",
        _ => "CVSS 9+",
    };
    let more = if cves.len() > 1 {
        format!(" and {} more", cves.len().saturating_sub(1))
    } else {
        String::new()
    };
    let shown: Vec<&str> = vers.into_iter().take(2).collect();
    Ok(format!(
        "{id} {pn} {}: {first}{more} ({tag})",
        shown.join(" ")
    ))
}

/// Sends a notification: title, body, critical. True when it was shown.
pub type Notify<'a> = &'a mut dyn FnMut(&str, &str, bool) -> bool;

/// The desktop notification, or a printed line in quiet mode.
pub fn notify_send(quiet: bool) -> impl FnMut(&str, &str, bool) -> bool {
    move |title: &str, body: &str, critical: bool| {
        if quiet {
            // A closed pipe is no reason to stop a check, but a text nobody
            // got is not a notification: the finding stays untold.
            use std::io::Write;
            return writeln!(
                std::io::stdout(),
                "[notification not sent, quiet mode] {title}\n{body}"
            )
            .is_ok();
        }
        let Some(prog) = crate::process::find_program("SEQNIX_NOTIFY_SEND", "notify-send") else {
            return false;
        };
        let prog = prog.to_string_lossy().into_owned();
        let urgency = if critical { "critical" } else { "normal" };
        let args = [
            prog.as_str(),
            "-a",
            "seqnix",
            "-u",
            urgency,
            "-i",
            "security-high",
            "--",
            title,
            body,
        ];
        let job = crate::process::Job::new(&args, Duration::from_secs(20));
        crate::process::run_job(&job).is_ok_and(|o| o.code == 0)
    }
}

fn days_between(now: Timestamp, then: Timestamp) -> i64 {
    now.0.saturating_sub(then.0).div_euclid(DAY_MICROS)
}

/// Send one batched notification. A finding counts as told only if sending
/// worked. Also says, at most every few days, that the check itself has
/// been failing.
pub fn deliver(
    store: &mut Map,
    ignores: &Map,
    status: &mut Map,
    now: Timestamp,
    notify: Notify,
) -> Result<bool, SourceError> {
    let now_s = now.iso();
    // (-rank, id, reminder, place, key): new findings, then reminders,
    // sorted by (-rank, id), a tie keeping that order.
    let mut items: Vec<(i32, String, bool, usize, String)> = Vec::new();
    if let Some(fs) = store.get("findings") {
        let fs = fs.as_object().ok_or_else(damaged)?;
        for (key, f) in fs.iter() {
            let f = f.as_object().ok_or_else(damaged)?;
            if effective_state(f, ignores)? != "open" {
                continue;
            }
            let r = rank_of(Some(req(f, "level")?));
            if r < rank("high") {
                continue;
            }
            let told = f.get("notified_level").filter(|v| !v.is_null());
            let fresh = told.is_none_or(|t| r > rank_of(Some(t))) || new_kev(f).is_some();
            let remind = !fresh
                && req(f, "level")?.as_str() == Some("critical")
                && f.get("notified_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso)
                    .is_none_or(|at| days_between(now, at) >= REMIND_CRITICAL_DAYS);
            if fresh || remind {
                let id = req(f, "id")?.as_str().ok_or_else(damaged)?.to_string();
                let place = items.len();
                items.push((r.saturating_neg(), id, !fresh, place, key.to_string()));
            }
        }
    }
    let mut sent = false;
    if !items.is_empty() {
        let any_fresh = items.iter().any(|i| !i.2);
        items.sort();
        let ordered: Vec<&String> = items.iter().map(|i| &i.4).collect();
        let fs = store
            .get("findings")
            .and_then(Value::as_object)
            .ok_or_else(damaged)?;
        let get = |k: &str| fs.get(k).and_then(Value::as_object).ok_or_else(damaged);
        let crit = ordered
            .iter()
            .filter(|k| {
                get(k).is_ok_and(|f| f.get("level").and_then(Value::as_str) == Some("critical"))
            })
            .count();
        let high = ordered.len().saturating_sub(crit);
        let parts: Vec<String> = [
            (crit > 0).then(|| format!("{crit} critical")),
            (high > 0).then(|| format!("{high} high")),
        ]
        .into_iter()
        .flatten()
        .collect();
        let mut head = format!("seqnix: {}", parts.join(", "));
        if !any_fresh {
            head.push_str(" (reminder)");
        }
        let mut lines = Vec::new();
        for k in ordered.iter().take(6) {
            lines.push(notification_line(get(k)?)?);
        }
        if ordered.len() > 6 {
            lines.push(format!(
                "\u{2026} and {} more",
                ordered.len().saturating_sub(6)
            ));
        }
        lines.push("For details run: seqnix".into());
        let keys: Vec<String> = ordered.iter().map(|k| (*k).clone()).collect();
        if notify(&head, &lines.join("\n"), crit > 0) {
            if let Some(Value::Object(fs)) = store.get_mut("findings") {
                for k in &keys {
                    if let Some(Value::Object(f)) = fs.get_mut(k) {
                        let level = f.get("level").cloned().unwrap_or(Value::Null);
                        f.insert("notified_level".into(), level);
                        f.insert("notified_at".into(), now_s.as_str().into());
                        f.insert(
                            "notified_kev".into(),
                            Value::Array(kev_ids(f).into_iter().map(Value::from).collect()),
                        );
                    }
                }
            }
            sent = true;
        }
    }
    // The checker reporting that it cannot check. Evaluated after the
    // attempt, so a laptop waking from a week of sleep does not complain
    // before trying.
    let when = |k: &str| status.get(k).and_then(Value::as_str).and_then(parse_iso);
    if let Some(since) = when("last_success").or_else(|| when("installed_at"))
        && now.0.saturating_sub(since.0) > STALE_MICROS
        && when("stale_notified").is_none_or(|t| now.0.saturating_sub(t.0) > STALE_MICROS)
    {
        // Rows that cannot be read name nothing: the warning still goes out
        // ("run seqnix to see the reason"), and an error here would come
        // after the findings above were told, so they would be told again.
        let mut bad: Vec<&str> = match status.get("sources") {
            Some(Value::Object(s)) => s
                .iter()
                .filter(|(_, v)| !v.get("ok").is_some_and(Value::truthy))
                .map(|(n, _)| n)
                .collect(),
            _ => Vec::new(),
        };
        bad.sort_unstable();
        let body = if bad.is_empty() {
            "Run seqnix to see the reason".to_string()
        } else {
            let shown: Vec<&str> = bad.into_iter().take(6).collect();
            format!("Not working: {}", shown.join(", "))
        };
        let title = format!(
            "seqnix: the check has been failing for {}",
            count(days_between(now, since), "day")
        );
        if notify(&title, &body, false) {
            status.insert("stale_notified".into(), now_s.as_str().into());
        }
    }
    Ok(sent)
}
