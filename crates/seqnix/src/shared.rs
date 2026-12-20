//! The NixOS system service's results, told to each user (`seqnix deliver`).
//!
//! On NixOS one system service checks the machine (`SEQNIX_ROLE=service`)
//! and writes `status.json` and `findings.json` for every user to read.
//! Each user's own unit runs `seqnix deliver`, which tells that user what
//! is new, by the same rules as a check that notifies by itself
//! (`findings::deliver`): what was told to whom is kept in the user's own
//! `notified.json`, never in the shared file. A finding found again counts
//! from its `episode` (set by the service where it forgets who was told):
//! being told before that is no longer being told.
//!
//! The service cannot reach a desktop, and its journal is not every user's
//! to read: a failed run (`service-result`, written by the unit's
//! `ExecStopPost`), a check that has not been full for days and shared
//! files that cannot be read are told here, to the users the machine's
//! owner chose (`SEQNIX_FAILURES_TO`: `everyone` or `wheel`).

use crate::SourceError;
use crate::findings::{Notify, STALE_DAYS, deliver};
use crate::json::{Map, Value};
use crate::state::{load_json, save_json, shared_dir, spath, state_dir};
use crate::time::{Timestamp, parse_iso};

const DAY_MICROS: i64 = 86_400_000_000;
use std::path::Path;

/// The user's own record of what was told.
pub const NOTIFIED_FILE: &str = "notified.json";

/// Whether failures of the check are this user's to hear about: everyone,
/// or the members of `wheel` (`/etc/group`, the user's primary group
/// included).
pub fn failures_are_mine() -> bool {
    match std::env::var("SEQNIX_FAILURES_TO").as_deref() {
        Ok("everyone") => true,
        Ok("wheel") => in_wheel(),
        _ => false,
    }
}

fn in_wheel() -> bool {
    let Some(user) = std::env::var("USER").ok().filter(|u| !u.is_empty()) else {
        return false;
    };
    let groups = std::fs::read_to_string("/etc/group").unwrap_or_default();
    let Some(wheel) = groups.lines().find(|l| l.starts_with("wheel:")) else {
        return false;
    };
    let mut parts = wheel.split(':');
    let gid = parts.nth(2).unwrap_or_default();
    if parts
        .next()
        .unwrap_or_default()
        .split(',')
        .any(|m| m == user)
    {
        return true;
    }
    // The primary group: the fourth field of the user's line in /etc/passwd.
    std::fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.split(':').next() == Some(user.as_str()))
        .any(|l| l.split(':').nth(3) == Some(gid))
}

fn when(m: &Map, k: &str) -> Option<Timestamp> {
    m.get(k).and_then(Value::as_str).and_then(parse_iso)
}

/// Tells this user what is new in the system service's results. Returns
/// whether the user's report should be built again (the results changed
/// since it was built).
pub fn deliver_for_user(
    now: Timestamp,
    notify: Notify,
    failures: bool,
) -> Result<bool, SourceError> {
    let Some(shared) = shared_dir() else {
        return Err(SourceError(
            "seqnix deliver is for the users of the NixOS system service".into(),
        ));
    };
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state_dir())
        .map_err(|e| SourceError(format!("cannot create the state directory: {e}")))?;
    // One at a time per user: two would tell the same finding twice.
    use std::os::unix::fs::OpenOptionsExt;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(spath("deliver.lock"))
        .map_err(|e| SourceError(format!("cannot create the lock file: {e}")))?;
    if lock.try_lock().is_err() {
        return Ok(false);
    }
    let now_s = now.iso();
    let path = spath(NOTIFIED_FILE);
    // A record that cannot be read starts again: at worst one finding is
    // told twice, never one not at all.
    let mut record = match load_json(&path, Value::Object(Map::new())) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    };
    if !record.contains_key("first_seen") {
        record.insert("first_seen".into(), now_s.as_str().into());
    }
    let status = load_json(&shared.join("status.json"), Value::Null);
    let store = load_json(&shared.join("findings.json"), Value::Object(Map::new()));
    let (status, store) = match (status, store) {
        (Ok(Value::Object(s)), Ok(Value::Object(f))) => (s, f),
        (Ok(Value::Null), _) | (Err(_), _) | (_, Err(_)) | (Ok(_), Ok(_)) => {
            // Could not look: said once STALE_DAYS have passed like that.
            unreadable(&mut record, now, notify, failures);
            save(&path, &record)?;
            return Ok(false);
        }
    };

    let mut ignores = match load_json(&spath("ignore.json"), Value::Object(Map::new())) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    };
    if let Ok(cfg) = crate::config::load_config() {
        crate::config::add_machine_ignores(&mut ignores, &store, cfg);
    }

    // The shared history with this user's own record of what was told.
    let told = record
        .get("told")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut view = store.clone();
    if let Some(Value::Object(fs)) = view.get_mut("findings") {
        let keys: Vec<String> = fs.iter().map(|(k, _)| k.to_string()).collect();
        for k in keys {
            let Some(Value::Object(f)) = fs.get_mut(&k) else {
                continue;
            };
            let episode = f.get("episode").and_then(Value::as_str).unwrap_or_default();
            let mine = told
                .get(&k)
                .and_then(Value::as_object)
                .filter(|t| t.get("at").and_then(Value::as_str).unwrap_or_default() >= episode);
            let (level, at) = match mine {
                Some(t) => (
                    t.get("level").cloned().unwrap_or(Value::Null),
                    t.get("at").cloned().unwrap_or(Value::Null),
                ),
                None => (Value::Null, Value::Null),
            };
            f.insert("notified_level".into(), level);
            f.insert("notified_at".into(), at);
            f.remove("notified_kev");
            if let Some(ids) = mine.and_then(|t| t.get("kev")) {
                f.insert("notified_kev".into(), ids.clone());
            }
            crate::findings::seed_kev(f);
        }
    }
    // The stale warning is a failure: only for those who hear of failures.
    let mut vstatus = status.clone();
    match record.get("stale_notified") {
        Some(v) => vstatus.insert("stale_notified".into(), v.clone()),
        None => {
            vstatus.remove("stale_notified");
        }
    }
    if !failures {
        vstatus.insert("stale_notified".into(), now_s.as_str().into());
    }
    // A history that reads as JSON but not as one: could not look, said as
    // results that cannot be read, never a silent exit.
    if deliver(&mut view, &ignores, &mut vstatus, now, &mut *notify).is_err() {
        unreadable(&mut record, now, notify, failures);
        save(&path, &record)?;
        return Ok(false);
    }

    // What was told, back into the record; findings no longer in the
    // history are forgotten (a closed one stays: back within a day it is
    // not told again).
    let mut new_told = Map::new();
    if let Some(fs) = view.get("findings").and_then(Value::as_object) {
        for (k, f) in fs.iter() {
            let (Some(level), Some(at)) = (
                f.get("notified_level").filter(|v| !v.is_null()),
                f.get("notified_at").filter(|v| !v.is_null()),
            ) else {
                continue;
            };
            let mut t = Map::new();
            t.insert("level".into(), level.clone());
            t.insert("at".into(), at.clone());
            if let Some(ids) = f.get("notified_kev") {
                t.insert("kev".into(), ids.clone());
            }
            new_told.insert(k.to_string(), Value::Object(t));
        }
    }
    record.insert("told".into(), Value::Object(new_told));
    record.remove("unreadable_since");
    record.remove("unreadable_told");
    if failures && let Some(v) = vstatus.get("stale_notified") {
        record.insert("stale_notified".into(), v.clone());
    }

    // A failed run of the service.
    if failures && let Ok(Value::Object(r)) = load_json(&shared.join("service-result"), Value::Null)
    {
        let result = r.get("result").and_then(Value::as_str).unwrap_or_default();
        let at = r.get("at").and_then(Value::as_str).unwrap_or_default();
        if result != "success"
            && !at.is_empty()
            && record.get("failure_told").and_then(Value::as_str) != Some(at)
            && notify(
                "seqnix: the vulnerability check of this computer failed",
                "Tell the administrator of this computer: systemctl status seqnix",
                false,
            )
        {
            record.insert("failure_told".into(), at.into());
        }
    }

    // The user's report is built again when the results changed.
    let finished = status.get("finished").cloned().unwrap_or(Value::Null);
    let rebuild = record.get("report_of") != Some(&finished);
    if rebuild {
        record.insert("report_of".into(), finished);
    }
    save(&path, &record)?;
    drop(lock);
    Ok(rebuild)
}

/// Shared files that cannot be read (the service never ran, or its folder
/// is not readable): told once they stayed so for [`STALE_DAYS`].
fn unreadable(record: &mut Map, now: Timestamp, notify: Notify, failures: bool) {
    let since = when(record, "unreadable_since").unwrap_or(now);
    if !record.contains_key("unreadable_since") {
        record.insert("unreadable_since".into(), now.iso().into());
    }
    let long = now.0.saturating_sub(since.0) > STALE_DAYS.saturating_mul(DAY_MICROS);
    if failures
        && long
        && !record.contains_key("unreadable_told")
        && notify(
            "seqnix: the results of the vulnerability check cannot be read",
            "Tell the administrator of this computer: systemctl status seqnix",
            false,
        )
    {
        record.insert("unreadable_told".into(), now.iso().into());
    }
}

fn save(path: &Path, record: &Map) -> Result<(), SourceError> {
    save_json(path, &Value::Object(record.clone()))
        .map_err(|e| SourceError(format!("cannot write {NOTIFIED_FILE}: {e}")))
}
