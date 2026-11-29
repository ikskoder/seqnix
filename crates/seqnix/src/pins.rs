//! What the pinned releases hold: the revision of each lock input that the
//! settings name (`lock_inputs`), found among the releases of the
//! configured channels, and that release's package index. The advice reads
//! it to say which pin to move to which release, or that the lock already
//! holds the fix and only a rebuild is missing (`display::action`).
//!
//! A revision is found by its name in the bucket list `delayed.rs` reads
//! (a release name ends in the first 12 characters of its commit), in the
//! series the configured channels are in now. A pin that is no release of
//! those series (a frozen commit, a pin of an older series) is "could not
//! look" for that pin, never "fine". The release's index is a file of the
//! store (`releases.rs`) that `pins.json` names by label, never an entry
//! of `pkgindex.json`: every entry there is read as a channel (insecure
//! marks, "an update fixes it"), and a frozen pin is none. It is fetched
//! once per release, and not at all when the store holds it already (the
//! newest release of a channel, the release N days old).
//!
//! The requests depend on the lock and the channels only, never on what is
//! installed. Nothing here opens, closes, raises or lowers a finding, and a
//! failure is its own status row, never a reason for an incomplete check.
//!
//! With strict privacy there are no requests at all: a list read again or
//! an index downloaded would tell the release server which revision the
//! lock pins (and a download that does not happen, that the file was at
//! hand). A pin is looked at only in a release the channels and the update
//! wait name this run, with the lists of the update wait; any other pin is
//! "not looked at" (`private`), as unknown as "could not look", and names
//! no file, so the store keeps none for it.

use crate::SourceError;
use crate::delayed::{ListGet, kept_list, read_list, read_release};
use crate::index::Net;
use crate::json::{Map, Value};
use crate::releases::{Names, Store};
use crate::time::Timestamp;

/// A list of releases as kept: (channel, folder, (name, published) each).
type KnownList = (String, String, Vec<(String, Timestamp)>);

/// The status row of this source.
pub const PINS_ROW: &str = "pinned releases";
/// The cache file.
pub const PINS_FILE: &str = "pins.json";

/// One pin of the lock: its label in the settings, the channel configured
/// for it (none for a frozen commit) and its revision (12 hex characters,
/// empty when the lock gave none).
pub struct Pin {
    pub label: String,
    pub channel: Option<String>,
    pub rev: String,
}

/// The release whose name ends in `.<rev>` in a list.
fn find_in<'a>(list: &'a [(String, Timestamp)], rev: &str) -> Option<&'a str> {
    list.iter()
        .map(|(n, _)| n.as_str())
        .find(|n| n.rsplit_once('.').is_some_and(|(_, h)| h == rev))
}

/// The lists this run can look in: the kept ones of the update wait
/// (inside `pkgindex.json`) and the ones of this file, by channel.
fn known_lists(index: &Map, cache: &Map, now: Timestamp) -> Vec<KnownList> {
    let mut out = Vec::new();
    for (_, ch) in index.iter() {
        let Some(d) = ch.get("delayed").and_then(Value::as_object) else {
            continue;
        };
        let Some(name) = d.get("channel").and_then(Value::as_str) else {
            continue;
        };
        if let Some((dir, list)) = kept_list(d, now, false) {
            out.push((name.to_string(), dir, list));
        }
    }
    if let Some(lists) = cache.get("lists").and_then(Value::as_object) {
        for (name, d) in lists.iter() {
            if let Some((dir, list)) = d.as_object().and_then(|d| kept_list(d, now, false)) {
                out.push((name.to_string(), dir, list));
            }
        }
    }
    out
}

/// Whether a list of `ch` read less than a day ago is at hand.
fn fresh_list(index: &Map, cache: &Map, ch: &str, now: Timestamp) -> bool {
    let wait = index.iter().any(|(_, c)| {
        c.get("delayed")
            .and_then(Value::as_object)
            .filter(|d| d.get("channel").and_then(Value::as_str) == Some(ch))
            .is_some_and(|d| kept_list(d, now, true).is_some())
    });
    let own = cache
        .get("lists")
        .and_then(|l| l.get(ch))
        .and_then(Value::as_object)
        .is_some_and(|d| kept_list(d, now, true).is_some());
    wait || own
}

/// Whether the lists at hand for `ch` hold the newest release its copy
/// knows (true when no copy names one: nothing to be behind).
fn newest_listed(index: &Map, cache: &Map, ch: &str, now: Timestamp) -> bool {
    let newest: Vec<&str> = index
        .iter()
        .filter(|(_, c)| c.get("channel").and_then(Value::as_str) == Some(ch))
        .filter_map(|(_, c)| c.get("release").and_then(Value::as_str))
        .collect();
    if newest.is_empty() {
        return true;
    }
    let lists = known_lists(index, cache, now);
    newest.iter().all(|r| {
        lists
            .iter()
            .any(|(c, _, list)| c == ch && list.iter().any(|(n, _)| n == r))
    })
}

/// A channel whose newest release is this one, with its index at hand.
fn newest_holds(index: &Map, store: &mut Store, release: &str) -> bool {
    index
        .iter()
        .any(|(_, c)| c.get("release").and_then(Value::as_str) == Some(release))
        && store.load(release)
}

fn list_value(dir: &str, list: &[(String, Timestamp)], now: Timestamp) -> Value {
    let mut d = Map::new();
    d.insert("listed".into(), Value::from(now.iso()));
    d.insert("dir".into(), dir.into());
    d.insert(
        "list".into(),
        Value::Array(
            list.iter()
                .map(|(n, t)| Value::from(vec![Value::from(n.as_str()), Value::from(t.iso())]))
                .collect(),
        ),
    );
    Value::Object(d)
}

/// Brings `cache` (the content of `pins.json`) up to date for `pins`.
/// Returns whether it changed and the status row: its detail, or the
/// failures (one per pin), with what could be found kept either way.
#[allow(clippy::too_many_arguments)]
pub fn sync_pins(
    index: &Map,
    store: &mut Store,
    cache: &mut Map,
    pins: &[Pin],
    configured: &[String],
    strict: bool,
    net: &mut Net,
    list_get: &mut ListGet,
) -> (bool, Result<String, SourceError>) {
    let now = net.now;
    let before = cache.clone();
    // Strict: only the lists of the update wait, none of this file's.
    let mut lists = match cache.get("lists") {
        Some(Value::Object(m)) if !strict => m.clone(),
        _ => Map::new(),
    };
    let named = crate::index::releases_named(index);
    // The channels to look in: each pin's own first, then every other
    // configured one.
    let mut channels: Vec<String> = Vec::new();
    for c in pins
        .iter()
        .filter_map(|p| p.channel.as_ref())
        .chain(configured)
    {
        if !channels.contains(c) {
            channels.push(c.clone());
        }
    }
    let mut read_now: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let mut labels = Map::new();
    let mut shown = Vec::new();
    for p in pins {
        let mut entry = Map::new();
        entry.insert("rev".into(), p.rev.as_str().into());
        let valid = p.rev.len() == 12
            && p.rev
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !valid {
            entry.insert("missing".into(), Value::Bool(true));
            labels.insert(p.label.clone(), Value::Object(entry));
            failed.push(format!(
                "{}: no revision (the lock file could not be read, or it has no revision for this input)",
                p.label
            ));
            continue;
        }
        let order: Vec<String> = p
            .channel
            .iter()
            .cloned()
            .chain(
                channels
                    .iter()
                    .filter(|c| Some(*c) != p.channel.as_ref())
                    .cloned(),
            )
            .collect();
        let mut cache_now = Map::new();
        cache_now.insert("lists".into(), Value::Object(lists.clone()));
        // The newest release of a channel first: no list and no download.
        let newest = index.iter().find_map(|(_, c)| {
            let r = c.get("release").and_then(Value::as_str)?;
            (r.rsplit_once('.').is_some_and(|(_, h)| h == p.rev) && newest_holds(index, store, r))
                .then(|| (String::new(), r.to_string()))
        });
        let mut found: Option<(String, String)> = newest.or_else(|| {
            known_lists(index, &cache_now, now)
                .into_iter()
                .find_map(|(_, dir, list)| {
                    find_in(&list, &p.rev).map(|n| (dir.clone(), n.to_string()))
                })
        });
        // Not in a list at hand: each channel's list is read again, at most
        // once a run, and once a day unless it lacks the newest release of
        // its channel (a pin moved to a release newer than the list).
        if found.is_none() && !strict {
            for ch in &order {
                let behind = !newest_listed(index, &cache_now, ch, now);
                if read_now.contains(ch) || (fresh_list(index, &cache_now, ch, now) && !behind) {
                    continue;
                }
                read_now.push(ch.clone());
                match read_list(ch, net, list_get) {
                    Ok((dir, list)) => {
                        lists.insert(ch.clone(), list_value(&dir, &list, now));
                        cache_now.insert("lists".into(), Value::Object(lists.clone()));
                        if let Some(n) = find_in(&list, &p.rev) {
                            found = Some((dir, n.to_string()));
                            break;
                        }
                    }
                    Err(e) => failed.push(format!("{}: {}", p.label, e.0)),
                }
            }
        }
        // Strict: only a release this run names for the channels or the
        // update wait, so its file is at hand for those and asked for by
        // nothing here.
        let found = match found {
            Some((_, n)) if strict && !named.contains(&n) => {
                entry.insert("private".into(), Value::Bool(true));
                labels.insert(p.label.clone(), Value::Object(entry));
                shown.push(format!("{}: not looked at (strict privacy)", p.label));
                continue;
            }
            f => f,
        };
        let Some((dir, name)) = found else {
            if strict {
                entry.insert("private".into(), Value::Bool(true));
                labels.insert(p.label.clone(), Value::Object(entry));
                shown.push(format!("{}: not looked at (strict privacy)", p.label));
                continue;
            }
            entry.insert("missing".into(), Value::Bool(true));
            labels.insert(p.label.clone(), Value::Object(entry));
            shown.push(format!(
                "{}: not a release of the configured channels",
                p.label
            ));
            continue;
        };
        // At hand already (a channel's newest release, the release N days
        // old, another pin, this pin's of an earlier run): not fetched.
        // Strict: a release named this run, so it is at hand, never fetched.
        let read = if strict {
            if store.load(&name) {
                Ok(true)
            } else {
                Err(SourceError("its package index is not at hand".into()))
            }
        } else {
            read_release(&dir, &name, net, store)
        };
        if let Err(e) = read {
            failed.push(format!("{}: {}", p.label, e.0));
            // The release this pin had before is no answer for the new one:
            // nothing is kept for it.
            labels.insert(p.label.clone(), Value::Object(entry));
            continue;
        }
        entry.insert("release".into(), name.as_str().into());
        labels.insert(p.label.clone(), Value::Object(entry));
        shown.push(format!("{}: {}", p.label, crate::text::clean(&name, 80)));
    }
    // The releases' indexes are files of the store, which keeps the ones
    // the labels name (`check.rs`); a copy of an older version held them
    // here.
    cache.remove("releases");
    let list_names: Vec<String> = lists.iter().map(|(k, _)| k.to_string()).collect();
    for n in list_names {
        if !channels.contains(&n) {
            lists.remove(&n);
        }
    }
    cache.insert("lists".into(), Value::Object(lists));
    cache.insert("labels".into(), Value::Object(labels));
    let changed = *cache != before;
    let result = if failed.is_empty() {
        Ok(shown.join(", "))
    } else {
        Err(SourceError(failed.join("; ")))
    };
    (changed, result)
}

/// One pin as the matching reads it: the release and its names, or None
/// when it could not be looked at.
pub struct PinView<'a> {
    pub label: String,
    pub release: Option<(&'a str, &'a Names)>,
    /// Not looked at because of strict privacy.
    pub private: bool,
}

/// What the matching needs: every pin, and whether the lock file was
/// changed after the running system was switched to.
pub struct Pins<'a> {
    pub views: Vec<PinView<'a>>,
    pub lock_newer: bool,
}

impl Pins<'_> {
    pub fn none() -> Pins<'static> {
        Pins {
            views: Vec::new(),
            lock_newer: false,
        }
    }
}

/// The pins of `cache` with their names from the store.
pub fn pin_views<'a>(store: &'a Store, cache: &'a Map) -> Vec<PinView<'a>> {
    let mut out = Vec::new();
    let Some(labels) = cache.get("labels").and_then(Value::as_object) else {
        return out;
    };
    for (label, e) in labels.iter() {
        let release = e
            .get("release")
            .and_then(Value::as_str)
            .and_then(|name| store.get(name).map(|r| (name, &r.names)));
        out.push(PinView {
            label: label.to_string(),
            release,
            private: e.get("private").is_some_and(Value::truthy),
        });
    }
    out
}

/// The releases the pins of `cache` name.
pub fn pin_releases(cache: &Map) -> Vec<String> {
    cache
        .get("labels")
        .and_then(Value::as_object)
        .map(|labels| {
            labels
                .values()
                .filter_map(|e| e.get("release").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_is_found_by_its_revision_only() {
        let t = Timestamp(0);
        let list = vec![
            ("nixos-26.05.100.aaaaaaaaaaaa".to_string(), t),
            ("nixos-26.05.200.bbbbbbbbbbbb".to_string(), t),
        ];
        assert_eq!(
            find_in(&list, "bbbbbbbbbbbb"),
            Some("nixos-26.05.200.bbbbbbbbbbbb")
        );
        assert_eq!(find_in(&list, "bbbbbbbbbbb"), None);
        assert_eq!(find_in(&list, "200"), None);
        assert_eq!(find_in(&list, "cccccccccccc"), None);
    }
}
