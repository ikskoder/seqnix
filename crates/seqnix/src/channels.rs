//! Which channels to check: from the settings, from a flake.lock, or the
//! channel the running system was built from. The pin age from a lock file
//! is decoration: a lock file of any shape may cost that line and nothing
//! else, unless it was the only thing naming the channels.

use crate::SourceError;
use crate::config::{Config, is_lock_channel};
use crate::json::{Map, Value};
use crate::time::Timestamp;
use std::path::PathBuf;

/// The node that the flake's own input `name` is locked to, or None.
///
/// Not `nodes[name]`: Nix numbers nodes that share a name (nixpkgs,
/// nixpkgs_2), and which of them gets the bare name depends on the other
/// inputs. The root node says which is which. An input that follows another
/// one is a path from the root. Real paths are a few steps long, so the walk
/// has a small budget: a file built to fan out costs the pin age, not the
/// run.
pub fn lock_node<'a>(lock: &'a Value, name: &str) -> Option<&'a Map> {
    let nodes = lock.get("nodes")?.as_object()?;
    let root = lock
        .get("root")
        .and_then(Value::as_str)
        .and_then(|r| nodes.get(r))
        .and_then(Value::as_object);
    let mut budget: i32 = 64;
    step(nodes, root, root, &Value::from(name), &mut budget)
}

fn step<'a>(
    nodes: &'a Map,
    root: Option<&'a Map>,
    node: Option<&'a Map>,
    key: &Value,
    budget: &mut i32,
) -> Option<&'a Map> {
    *budget = budget.saturating_sub(1);
    let inputs = node
        .and_then(|n| n.get("inputs"))
        .and_then(Value::as_object);
    let reference = match key {
        Value::String(k) => inputs.and_then(|i| i.get(k)),
        _ => None,
    };
    if *budget < 0 {
        return None;
    }
    match reference {
        Some(Value::String(r)) => nodes.get(r).and_then(Value::as_object),
        Some(Value::Array(path)) if !path.is_empty() => {
            let mut at = root;
            for part in path {
                at = Some(step(nodes, root, at, part, budget)?);
            }
            at
        }
        _ => None,
    }
}

/// `[0-9a-f]{7,64}`, whole.
fn is_rev(s: &str) -> bool {
    (7..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d")`, or
/// None outside the years 1 to 9999.
pub fn lock_date(when: i64) -> Option<String> {
    let micros = when.checked_mul(1_000_000)?;
    let iso = Timestamp(micros).iso();
    let date = iso.split('T').next()?.to_string();
    let year: i64 = date.rsplitn(3, '-').nth(2)?.parse().ok()?;
    (1..=9999).contains(&year).then_some(date)
}

fn entry(channel: Option<&str>) -> Map {
    let mut e = Map::new();
    e.insert("channel".into(), channel.map_or(Value::Null, Value::from));
    e.insert("rev".into(), "".into());
    e.insert("date".into(), Value::Null);
    e
}

/// `~` and `~/...` as the home directory, as `expanduser` does for them.
pub fn expand_home(p: &str) -> PathBuf {
    match p.strip_prefix('~') {
        Some("") => crate::state::home(),
        Some(rest) if rest.starts_with('/') => {
            crate::state::home().join(rest.trim_start_matches('/'))
        }
        _ => PathBuf::from(p),
    }
}

/// Larger than any flake.lock.
const MAX_LOCK_BYTES: u64 = 16 << 20;

/// The lock file as JSON with `nodes` an object, or None.
pub fn read_lock(path: &str) -> Option<Value> {
    let bytes = crate::state::read_capped(&expand_home(path), MAX_LOCK_BYTES).ok()?;
    let lock = crate::json::parse(&bytes).ok()?;
    lock.get("nodes").and_then(Value::as_object)?;
    Some(lock)
}

/// The channel the running system was built from, from its version string
/// (`26.05.123.abc` is nixos-26.05, `26.05pre...` a channel build of
/// unstable). Anchored: a custom label may carry digits anywhere.
pub fn channel_of_version(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let digits = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    if !(digits(0) && digits(1) && b.get(2) == Some(&b'.') && digits(3) && digits(4)) {
        return None;
    }
    if text.get(5..8) == Some("pre") {
        return Some("nixos-unstable".into());
    }
    text.get(..5).map(|v| format!("nixos-{v}"))
}

/// The channel of the running system: `SEQNIX_TEST_NIXOS_VERSION` (a test
/// hook), none under test fixtures (a test must not depend on the machine
/// it runs on), else `/run/current-system/nixos-version`.
pub fn detect_channel() -> Option<String> {
    let text = match std::env::var("SEQNIX_TEST_NIXOS_VERSION") {
        Ok(t) => t,
        Err(_) if std::env::var_os("SEQNIX_TEST_FIXTURES").is_some_and(|v| !v.is_empty()) => {
            return None;
        }
        Err(_) => std::fs::read_to_string("/run/current-system/nixos-version")
            .ok()?
            .trim_matches(crate::text::is_space)
            .to_string(),
    };
    channel_of_version(&text)
}

/// Label -> {channel, rev, date} and a note about the lock file.
/// `lock` is the lock file already read (None: it could not be read),
/// `detect` the channel of the running system when nothing else names one.
pub fn channels_info(
    cfg: &Config,
    lock: Option<Option<Value>>,
    detect: impl FnOnce() -> Option<String>,
) -> Result<(Map, String), SourceError> {
    let mut out = Map::new();
    for (label, ch) in &cfg.channels {
        out.insert(label.clone(), Value::Object(entry(Some(ch))));
    }
    let mut note = String::new();
    let lock = if !cfg.lock_file.is_empty() && !cfg.lock_inputs.is_empty() {
        let read = lock.unwrap_or_else(|| read_lock(&cfg.lock_file));
        if read.is_none() {
            note = "the lock file could not be read, the age of the pins is unknown".into();
        }
        read
    } else {
        None
    };
    for (label, input) in &cfg.lock_inputs {
        let Some(n) = lock.as_ref().and_then(|l| lock_node(l, input)) else {
            if lock.is_some() && note.is_empty() {
                note = format!("the lock file has no input {input}");
            }
            continue;
        };
        let obj = |k: &str| n.get(k).and_then(Value::as_object);
        let reference = obj("original")
            .and_then(|o| o.get("ref"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !out.contains_key(label) {
            let ch = is_lock_channel(reference).then_some(reference);
            out.insert(label.clone(), Value::Object(entry(ch)));
        }
        let locked = obj("locked");
        let rev = locked
            .and_then(|l| l.get("rev"))
            .and_then(Value::as_str)
            .filter(|r| is_rev(r))
            .map(|r| r.chars().take(12).collect::<String>())
            .unwrap_or_default();
        // An integer only: not a bool, not a fraction.
        let date = match locked.and_then(|l| l.get("lastModified")) {
            Some(Value::Number(n)) if n.is_int() => n.as_i64().and_then(lock_date),
            _ => None,
        };
        if let Some(e) = out.get_mut(label).and_then(Value::as_object_mut) {
            e.insert("rev".into(), rev.into());
            e.insert("date".into(), date.map_or(Value::Null, Value::from));
        }
    }
    let named = out.values().any(|v| {
        v.get("channel")
            .and_then(Value::as_str)
            .is_some_and(|c| !c.is_empty())
    });
    if !named {
        if !cfg.lock_inputs.is_empty() {
            // The owner pointed at the lock file for the channels. Guessing
            // another one from the system version would be a quiet switch.
            let mut inputs: Vec<&str> = cfg.lock_inputs.iter().map(|(_, v)| v.as_str()).collect();
            inputs.sort_unstable();
            return Err(SourceError(format!(
                "the settings take the channels from the lock file, and no channel name could be read from it (inputs: {}): set channels in the settings",
                inputs.join(", ")
            )));
        }
        if let Some(ch) = detect() {
            let mut e = entry(Some(&ch));
            e.insert("detected".into(), Value::Bool(true));
            out.insert("system".into(), Value::Object(e));
        }
    }
    Ok((out, note))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(
            channel_of_version("26.05.13936.ac588ef1c914 (Yarara)"),
            Some("nixos-26.05".into())
        );
        assert_eq!(
            channel_of_version("26.11pre1117658.d4f25a3e5620"),
            Some("nixos-unstable".into())
        );
        assert_eq!(channel_of_version("my-26.05"), None);
        assert_eq!(channel_of_version("2.05"), None);
    }

    #[test]
    fn dates() {
        assert_eq!(lock_date(1_794_488_728), Some("2026-11-12".into()));
        assert_eq!(lock_date(-1), Some("1969-12-31".into()));
        assert_eq!(lock_date(253_402_300_800), None);
        assert_eq!(lock_date(i64::MAX), None);
    }
}
