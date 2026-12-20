//! The release a channel had N days ago, for an update wait
//! (`update_delay_days` in the settings): an owner who moves the pins only to
//! a release published at least N days ago sees in the report, next to the
//! newest release, what that older one holds.
//!
//! The rule, so the release shown is the one such a wait would take: the
//! releases of the channel's series as the bucket behind releases.nixos.org
//! lists them, each dated by the LastModified of its marker object (written
//! last, when the release is published), and of these the newest published
//! at or before now minus N days. Beta releases have another name and are
//! not in the series, so right after a new series starts there is none old
//! enough: said as such.
//!
//! It only shows. Nothing here closes, opens, raises or lowers a finding or
//! changes the advice, and a failure is its own status row, never a reason
//! for an incomplete check. The requests depend on the configured channels
//! and N only.

use crate::SourceError;
use crate::index::{Index, Net, channel_url, fetch};
use crate::json::{Map, Value};
use crate::releases::{Names, Release, Store};
use crate::time::{Timestamp, parse_iso};
use std::collections::BTreeSet;

/// The list of releases: the bucket behind releases.nixos.org, which has
/// no listing of its own (its page reads this one in the browser).
pub const RELEASES_LIST_URL: &str = "https://nix-releases.s3.amazonaws.com/";
/// Where a release's files are.
pub const RELEASES_URL: &str = "https://releases.nixos.org/";
/// The status row of this source.
pub const DELAY_ROW: &str = "delayed releases";
/// Pages of the list followed before giving up: more is no series.
const LIST_PAGES: usize = 10;
/// One page is about 45 KB for 100 releases, and comes in seconds.
pub const LIST_BYTES: u64 = 2 << 20;
pub const LIST_SECONDS: u64 = 30;
const DAY_MICROS: i64 = 86_400_000_000;

/// A release name as an update wait reads it (`^(nixos|nixpkgs)-(\d+\.\d+)(pre|\.)
/// (\d+)\.[0-9a-f]+$`): its series (`nixos-26.05.`, `nixos-26.11pre`) and
/// its counter.
pub fn release_parts(name: &str) -> Option<(String, u64)> {
    fn digits(s: &str) -> Option<(&str, &str)> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        (n > 0).then(|| s.split_at(n))
    }
    let (family, rest) = name.split_once('-')?;
    if family != "nixos" && family != "nixpkgs" {
        return None;
    }
    let (major, rest) = digits(rest)?;
    let (minor, rest) = digits(rest.strip_prefix('.')?)?;
    let (sep, rest) = match rest.strip_prefix("pre") {
        Some(r) => ("pre", r),
        None => (".", rest.strip_prefix('.')?),
    };
    let (count, rest) = digits(rest)?;
    let hash = rest.strip_prefix('.')?;
    if hash.is_empty()
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some((
        format!("{family}-{major}.{minor}{sep}"),
        count.parse().ok()?,
    ))
}

/// The directory and the release name in the address a channel redirects
/// to: `https://releases.nixos.org/nixos/26.05/nixos-26.05.14561.b349185bb79c/
/// packages.json.br` gives `nixos/26.05/` and the name. The directory goes
/// into a URL: plain segments of `[a-z0-9.-]` only, no `..`.
pub fn release_place(url: &str) -> Option<(String, String)> {
    let path = url
        .strip_prefix(RELEASES_URL)?
        .strip_suffix("/packages.json.br")?;
    let (dir, name) = path.rsplit_once('/')?;
    release_parts(name)?;
    let plain = |seg: &str| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    };
    if !dir.split('/').all(plain) {
        return None;
    }
    Some((format!("{dir}/"), name.to_string()))
}

/// The text between `<tag>` and `</tag>` from `from` on, and where it ends.
fn element<'a>(xml: &'a str, tag: &str, from: usize) -> Option<(&'a str, usize)> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let rest = xml.get(from..)?;
    let start = rest.find(&open)?.checked_add(open.len())?;
    let len = rest.get(start..)?.find(&close)?;
    let text = rest.get(start..start.checked_add(len)?)?;
    Some((
        text,
        from.checked_add(start)?
            .checked_add(len)?
            .checked_add(close.len())?,
    ))
}

/// One page of the list: (key, LastModified) of each object, whether more
/// follow and the marker to ask with. A page without the list's own
/// element, cut short, or with an object it cannot read is a changed shape.
pub struct Page {
    pub objects: Vec<(String, String)>,
    pub truncated: bool,
    pub next: Option<String>,
}

pub fn read_page(body: &[u8]) -> Result<Page, SourceError> {
    let shape = || SourceError("the list of releases changed shape".into());
    let xml = std::str::from_utf8(body).map_err(|_| shape())?;
    // A page cut short would lose its last releases without a word.
    if !xml.contains("<ListBucketResult") || !xml.trim_end().ends_with("</ListBucketResult>") {
        return Err(shape());
    }
    let truncated = match element(xml, "IsTruncated", 0) {
        Some(("true", _)) => true,
        Some(("false", _)) => false,
        _ => return Err(shape()),
    };
    let next = element(xml, "NextMarker", 0).map(|(t, _)| t.to_string());
    let mut objects = Vec::new();
    let mut at = 0;
    while let Some((body, end)) = element(xml, "Contents", at) {
        let key = element(body, "Key", 0).map(|(t, _)| t);
        let when = element(body, "LastModified", 0).map(|(t, _)| t);
        match (key, when) {
            (Some(k), Some(w)) => objects.push((k.to_string(), w.to_string())),
            _ => return Err(shape()),
        }
        at = end;
    }
    if xml.matches("<Contents>").count() != objects.len() {
        return Err(shape());
    }
    Ok(Page {
        objects,
        truncated,
        next,
    })
}

/// A query value: what the list's keys may hold, with `/` written out.
fn query(s: &str) -> String {
    s.replace('/', "%2F")
}

/// How the list is fetched: its own size and time limit, not the index's.
pub type ListGet<'a> = dyn FnMut(&str) -> Result<crate::http::Resp, SourceError> + 'a;

/// The releases of one series, oldest first: (name, published). From the
/// pages `get` answers, all of them or a failure, never a part.
pub fn list_series(
    dir: &str,
    stem: &str,
    get: &mut ListGet,
) -> Result<Vec<(String, Timestamp)>, SourceError> {
    let shape = || SourceError("the list of releases changed shape".into());
    let mut found: Vec<(u64, String, Timestamp)> = Vec::new();
    let mut marker: Option<String> = None;
    for _ in 0..LIST_PAGES {
        let mut url = format!(
            "{RELEASES_LIST_URL}?prefix={}&delimiter=%2F&max-keys=1000",
            query(&format!("{dir}{stem}"))
        );
        if let Some(m) = &marker {
            url.push_str(&format!("&marker={}", query(m)));
        }
        let r = get(&url)?;
        if r.status != 200 {
            return Err(SourceError(format!(
                "the list of releases answered {}",
                r.status
            )));
        }
        let page = read_page(&r.data)?;
        for (key, when) in &page.objects {
            let Some(name) = key.strip_prefix(dir) else {
                continue;
            };
            // Only the series itself, exactly as an update wait takes it; a key
            // that is anything else never reaches a URL.
            let Some((series, count)) = release_parts(name) else {
                continue;
            };
            if series != stem {
                continue;
            }
            let Some(t) = parse_iso(when) else {
                return Err(shape());
            };
            found.push((count, name.to_string(), t));
        }
        if !page.truncated {
            found.sort_by_key(|a| a.0);
            // Each release is published after the one before it; dates that
            // do not rise with the counter are no list of releases (a copied
            // bucket would date them all alike).
            if found.windows(2).any(|w| matches!(w, [a, b] if b.2 < a.2)) {
                return Err(shape());
            }
            return Ok(found.into_iter().map(|(_, n, t)| (n, t)).collect());
        }
        // The marker goes into the next URL: a release of this series (or
        // its folder), nothing else, and not the one asked with.
        let next = page.next.ok_or_else(shape)?;
        let plain = next
            .strip_prefix(dir)
            .map(|n| n.strip_suffix('/').unwrap_or(n))
            .and_then(release_parts)
            .is_some_and(|(series, _)| series == stem);
        if !plain || marker.as_ref() == Some(&next) {
            return Err(shape());
        }
        marker = Some(next);
    }
    Err(SourceError(format!(
        "the list of releases is longer than {LIST_PAGES} pages"
    )))
}

/// The kept copy of `label` when it answers for this channel and wait.
fn kept<'a>(index: &'a Map, label: &str, ch: &str, days: u16) -> Option<&'a Map> {
    let d = index.get(label)?.get("delayed")?.as_object()?;
    (d.get("channel").and_then(Value::as_str) == Some(ch)
        && d.get("days").and_then(Value::as_i64) == Some(i64::from(days)))
    .then_some(d)
}

/// A folder of the bucket as it may go into a URL: plain segments of
/// `[a-z0-9.-]`, no `..`, ending in `/`.
fn plain_dir(dir: &str) -> bool {
    dir.strip_suffix('/').is_some_and(|d| {
        d.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        })
    })
}

/// The kept list of a copy: its folder and its releases, checked again as
/// they go into URLs. `fresh`: only while it is less than a day old. A list
/// dated in the future (the clock moved back) is no list.
pub(crate) fn kept_list(
    d: &Map,
    now: Timestamp,
    fresh: bool,
) -> Option<(String, Vec<(String, Timestamp)>)> {
    let listed = d
        .get("listed")
        .and_then(Value::as_str)
        .and_then(parse_iso)?;
    if listed.0 > now.0 || (fresh && now.0.saturating_sub(listed.0) >= DAY_MICROS) {
        return None;
    }
    let dir = d.get("dir")?.as_str()?.to_string();
    if !plain_dir(&dir) {
        return None;
    }
    let mut list = Vec::new();
    for e in d.get("list")?.as_array()? {
        let e = e.as_array()?;
        let name = e.first()?.as_str()?;
        release_parts(name)?;
        list.push((name.to_string(), parse_iso(e.get(1)?.as_str()?)?));
    }
    Some((dir, list))
}

/// The channel's folder and the list of its series, read now.
pub(crate) fn read_list(
    ch: &str,
    net: &mut Net,
    list_get: &mut ListGet,
) -> Result<(String, Vec<(String, Timestamp)>), SourceError> {
    let head = (net.head)(&channel_url(ch))?;
    if head.status != 200 {
        return Err(SourceError(format!(
            "channel {ch} answered {}",
            head.status
        )));
    }
    let place = release_place(&head.url);
    let series = place.as_ref().and_then(|(_, n)| release_parts(n));
    let (Some((dir, _)), Some((stem, _))) = (place, series) else {
        return Err(SourceError(format!(
            "cannot read the release series of channel {ch}"
        )));
    };
    let list = list_series(&dir, &stem, list_get)?;
    Ok((dir, list))
}

/// The index of one release, by its name in the folder, brought into
/// `store` unless it is there already (the newest release of a channel, a
/// pin or the release N days old of another wait). It is kept whole, the
/// insecure marks included: the release may be a channel's newest one
/// later. True when it was downloaded now.
pub(crate) fn read_release(
    dir: &str,
    name: &str,
    net: &mut Net,
    store: &mut Store,
) -> Result<bool, SourceError> {
    if store.load(name) {
        return Ok(false);
    }
    store.can_write()?;
    let url = format!("{RELEASES_URL}{dir}{name}/packages.json.br");
    let (names, insecure) = fetch(&url, name, net)?;
    store.put(Release {
        name: name.to_string(),
        insecure,
        names,
    })?;
    Ok(true)
}

/// What a chosen release brings into the copy.
const CHOICE: [&str; 3] = ["release", "published", "none"];

/// When the release N days old is not at hand (it was never a channel's
/// newest here: the channel released twice between two checks), a release
/// at hand published at most this many days before it is taken instead of
/// a download. The owner's choice, made with the files of the
/// releases a label had as its newest kept for the wait: it replaced a week
/// for which a release downloaded for the wait stayed chosen.
const SLACK_DAYS: i64 = 2;

/// At most this many releases a label had as its newest are kept for the
/// wait (`seen`), so the files stay bounded whatever N and however often
/// the channel releases (a file is about 7 MB; nixos-26.05 released 7 times
/// in 14 days). With the thinning below, a wait of up
/// to 17 days downloads nothing in the steady state; a longer one now and
/// then.
const MAX_SEEN: usize = 10;

/// The kept releases are thinned to about one in this many days, or more
/// days when the wait is long: N + 3 days spread over [`MAX_SEEN`].
const THIN_DAYS: i64 = 1;

/// How far apart the kept releases may be thinned for a wait of `days`,
/// in microseconds.
fn thin_micros(days: u16) -> i64 {
    let window = i64::from(days).saturating_add(SLACK_DAYS).saturating_add(1);
    let per = window
        .saturating_mul(DAY_MICROS)
        .checked_div(i64::try_from(MAX_SEEN).unwrap_or(i64::MAX))
        .unwrap_or(0);
    per.max(THIN_DAYS.saturating_mul(DAY_MICROS))
}

/// Thins what a label keeps of its earlier newest releases (`seen`) to
/// what the wait can still take: released into the label no earlier than
/// N + [`SLACK_DAYS`] + 1 days ago and not ahead of the clock, one dropped
/// where its neighbours are no further apart than [`thin_micros`], at most
/// [`MAX_SEEN`], the newest. True when it changed.
pub(crate) fn thin_seen(index: &mut Map, label: &str, days: u16, now: Timestamp) -> bool {
    let Some(Value::Object(m)) = index.get_mut(label) else {
        return false;
    };
    let thin = thin_micros(days);
    let oldest = now.0.saturating_sub(
        (i64::from(days).saturating_add(SLACK_DAYS).saturating_add(1)).saturating_mul(DAY_MICROS),
    );
    let mut v: Vec<(String, i64)> = crate::index::seen_of(&Value::Object(m.clone()))
        .into_iter()
        .filter_map(|(r, at)| Some((r, parse_iso(&at)?.0)))
        .filter(|(_, t)| *t <= now.0 && *t >= oldest)
        .collect();
    v.sort_by_key(|(_, t)| *t);
    // From the newest down: one whose newer and older neighbours are close
    // enough leaves no gap the wait could not bridge.
    let mut newer = m
        .get("since")
        .and_then(Value::as_str)
        .and_then(parse_iso)
        .map_or(now.0, |t| t.0);
    let mut kept: Vec<(String, i64)> = Vec::new();
    for i in (0..v.len()).rev() {
        let Some((r, t)) = v.get(i).cloned() else {
            continue;
        };
        let older = i.checked_sub(1).and_then(|o| v.get(o)).map(|(_, t)| *t);
        if older.is_some_and(|o| newer.saturating_sub(o) <= thin) {
            continue;
        }
        newer = t;
        kept.push((r, t));
    }
    kept.truncate(MAX_SEEN);
    kept.reverse();
    let new: Vec<Value> = kept
        .into_iter()
        .map(|(r, t)| Value::from(vec![Value::from(r), Value::from(Timestamp(t).iso())]))
        .collect();
    let old = m.get("seen").cloned();
    let new = (!new.is_empty()).then_some(Value::Array(new));
    if old == new {
        return false;
    }
    match new {
        Some(n) => {
            m.insert("seen".into(), n);
        }
        None => {
            m.remove("seen");
        }
    }
    true
}

/// Brings the copy of the release `days` old of one channel up to date;
/// true when it changed. The newest release's copy must be there already
/// (`index::sync_channel`). The list is read at most once a day and kept,
/// and the release is chosen from it on every run, so it moves on the day
/// it turns N days old; when it cannot be read again, the kept list still
/// answers (a release in it only gets older) and the failure is reported.
/// The release's index is fetched only when no file the channels name holds
/// it (a label's newest release, one it had as its newest before, a wait's
/// earlier choice; never a pin, so the lock does not decide a download);
/// when that fails, the release chosen before stays. Unless `want_fresh`,
/// a release at hand published at most [`SLACK_DAYS`] before it is taken
/// instead of a download. On a failure the copy may still have changed:
/// the caller saves it either way.
#[allow(clippy::too_many_arguments)]
pub fn sync_delayed(
    index: &mut Map,
    store: &mut Store,
    label: &str,
    ch: &str,
    days: u16,
    want_fresh: bool,
    net: &mut Net,
    list_get: &mut ListGet,
) -> Result<bool, SourceError> {
    let now = net.now;
    let Some(latest) = index.get(label).and_then(Value::as_object).cloned() else {
        return Err(SourceError(format!(
            "{ch}: the newest release is not known yet"
        )));
    };
    let latest_release = latest
        .get("release")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let old = latest
        .get("delayed")
        .and_then(Value::as_object)
        .filter(|d| d.get("channel").and_then(Value::as_str) == Some(ch))
        .cloned();
    let mut changed = false;
    // A copy for another channel answers another question.
    if latest.contains_key("delayed") && old.is_none() {
        if let Some(Value::Object(m)) = index.get_mut(label) {
            m.remove("delayed");
        }
        changed = true;
    }
    let mut failure: Option<SourceError> = None;
    let (dir, list, listed) = match old.as_ref().and_then(|d| kept_list(d, now, true)) {
        Some((dir, list)) => {
            let listed = old
                .as_ref()
                .and_then(|d| d.get("listed"))
                .cloned()
                .unwrap_or(Value::Null);
            (dir, list, listed)
        }
        None => match read_list(ch, net, list_get) {
            Ok((dir, list)) => (dir, list, Value::from(now.iso())),
            Err(e) => {
                let Some((dir, list)) = old.as_ref().and_then(|d| kept_list(d, now, false)) else {
                    return Err(e);
                };
                failure = Some(e);
                let listed = old
                    .as_ref()
                    .and_then(|d| d.get("listed"))
                    .cloned()
                    .unwrap_or(Value::Null);
                (dir, list, listed)
            }
        },
    };
    if list.is_empty() {
        return Err(SourceError(format!(
            "the list of releases of {ch} is empty"
        )));
    }
    let cutoff = now
        .0
        .saturating_sub(i64::from(days).saturating_mul(DAY_MICROS));
    // Never newer than the newest copy: that copy is the newest release
    // this check knows. Counters are the commit count, which rises across
    // series too.
    let count = |n: &str| release_parts(n).map(|(_, c)| c);
    let Some(top) = count(&latest_release) else {
        return Err(SourceError(format!(
            "cannot read the name of the newest release of {ch}"
        )));
    };
    let chosen = list
        .iter()
        .rev()
        .find(|(n, t)| t.0 <= cutoff && count(n).is_some_and(|c| c <= top))
        .cloned();
    // What the channels name and what they had as their newest: the files
    // a choice may take without a download. Never a pin.
    let mut pool: BTreeSet<String> = crate::index::releases_named(index).into_iter().collect();
    for (_, e) in index.iter() {
        pool.extend(crate::index::seen_of(e).into_iter().map(|(r, _)| r));
    }
    let held = |store: &mut Store, n: &str| pool.contains(n) && store.load(n);
    let chosen = match chosen {
        Some((exact, at)) if !want_fresh && !held(store, &exact) => {
            let floor = at.0.saturating_sub(SLACK_DAYS.saturating_mul(DAY_MICROS));
            let near = list
                .iter()
                .rev()
                .filter(|(n, t)| t.0 <= at.0 && t.0 >= floor && count(n).is_some_and(|c| c <= top))
                .find(|(n, _)| held(store, n))
                .cloned();
            near.or(Some((exact, at)))
        }
        other => other,
    };
    let mut d = Map::new();
    d.insert("channel".into(), ch.into());
    d.insert("days".into(), Value::from(i64::from(days)));
    d.insert("listed".into(), listed);
    d.insert("dir".into(), dir.as_str().into());
    d.insert(
        "list".into(),
        Value::Array(
            list.iter()
                .map(|(n, t)| Value::from(vec![Value::from(n.as_str()), Value::from(t.iso())]))
                .collect(),
        ),
    );
    // The date of the release the newest copy holds, when the list has it.
    if let Some((_, t)) = list.iter().find(|(n, _)| *n == latest_release) {
        d.insert("latest_published".into(), t.iso().into());
    }
    match chosen {
        None => {
            d.insert("none".into(), Value::Bool(true));
        }
        Some((name, at)) => {
            let reuse = old
                .as_ref()
                .is_some_and(|o| o.get("release").and_then(Value::as_str) == Some(name.as_str()))
                && store.load(&name);
            let got = if reuse {
                Ok(())
            } else {
                read_release(&dir, &name, net, store).map(|_| ())
            };
            match got {
                Ok(()) => {
                    d.insert("release".into(), name.as_str().into());
                    d.insert("published".into(), at.iso().into());
                }
                Err(e) => {
                    // The release chosen before for this wait stays, with the
                    // new list; one chosen for another wait is no answer.
                    let same_wait = old
                        .as_ref()
                        .filter(|o| o.get("days").and_then(Value::as_i64) == Some(i64::from(days)));
                    for k in CHOICE {
                        if let Some(v) = same_wait.and_then(|o| o.get(k)) {
                            d.insert(k.into(), v.clone());
                        }
                    }
                    failure = Some(match failure.take() {
                        Some(first) => SourceError(format!("{}; {}", first.0, e.0)),
                        None => e,
                    });
                }
            }
        }
    }
    let new = Value::Object(d);
    if old.map(Value::Object).as_ref() != Some(&new)
        && let Some(Value::Object(m)) = index.get_mut(label)
    {
        m.insert("delayed".into(), new);
        changed = true;
    }
    match failure {
        Some(e) => Err(e),
        None => Ok(changed),
    }
}

/// Every configured channel's copy of the release `days` old, or none of
/// them when the wait is off. Returns whether the copy changed and the
/// failures, one per channel. Not a source the check depends on.
pub fn sync_all_delayed(
    index: &mut Map,
    store: &mut Store,
    labels: &[(String, String)],
    days: Option<u16>,
    want_fresh: bool,
    net: &mut Net,
    list_get: &mut ListGet,
) -> (bool, Result<(), SourceError>) {
    let mut changed = false;
    let Some(days) = days else {
        let labels: Vec<String> = index.iter().map(|(k, _)| k.to_string()).collect();
        for k in labels {
            if let Some(Value::Object(m)) = index.get_mut(&k) {
                // Without the wait nothing reads what a label had before.
                changed |= m.remove("delayed").is_some();
                changed |= m.remove("seen").is_some();
            }
        }
        return (changed, Ok(()));
    };
    let mut failed = Vec::new();
    for (label, ch) in labels {
        let before = index.get(label).and_then(|c| c.get("delayed")).cloned();
        let result = sync_delayed(index, store, label, ch, days, want_fresh, net, list_get);
        // Whatever the wait answered: what the label keeps for it stays
        // bounded also while the list cannot be read.
        changed |= thin_seen(index, label, days, net.now);
        match result {
            Ok(c) => changed |= c,
            Err(e) => {
                // The copy may have changed with a failure too (a new list
                // kept, the release chosen before kept).
                changed |= index.get(label).and_then(|c| c.get("delayed")) != before.as_ref();
                // Nothing kept for this wait: the findings say "could not
                // look", not nothing at all (as if the wait were off).
                if kept(index, label, ch, days).is_none()
                    && let Some(Value::Object(m)) = index.get_mut(label)
                {
                    let mut d = Map::new();
                    d.insert("channel".into(), ch.as_str().into());
                    d.insert("days".into(), Value::from(i64::from(days)));
                    m.insert("delayed".into(), Value::Object(d));
                    changed = true;
                }
                failed.push(format!("{label}: {e}"));
            }
        }
    }
    let result = if failed.is_empty() {
        Ok(())
    } else {
        Err(SourceError(failed.join("; ")))
    };
    (changed, result)
}

/// The status row: the release each channel had `days` days ago.
pub fn delayed_detail(index: &Map, labels: &[(String, String)], days: u16) -> String {
    let mut rows = Vec::new();
    for (label, _) in labels {
        let d = index.get(label).and_then(|c| c.get("delayed"));
        let text = match d.and_then(|d| d.get("release")).and_then(Value::as_str) {
            Some(r) => crate::text::clean(r, 80),
            None if d.is_some_and(|d| d.get("none").is_some_and(Value::truthy)) => {
                "none old enough yet".to_string()
            }
            None => "not known".into(),
        };
        rows.push(format!("{label}: {text}"));
    }
    // The lag first: it holds for every channel of the row.
    format!("lag: {days} days, {}", rows.join(", "))
}

/// One channel's release `days` old as the matching reads it: its name,
/// date and names, or why there is none. `Err` is "could not look".
pub enum Delayed<'a> {
    Release {
        release: &'a str,
        published: &'a str,
        names: &'a Names,
    },
    NoneOldEnough,
}

/// The release `days` old of `label` in the index copy, None when the wait
/// is off for it (no copy kept), `Some(Err)` when it could not be looked at.
pub fn delayed_of<'a>(index: &Index<'a>, label: &str) -> Option<Result<Delayed<'a>, ()>> {
    let d = index.entry(label)?.get("delayed")?.as_object()?;
    if d.get("none").is_some_and(Value::truthy) {
        return Some(Ok(Delayed::NoneOldEnough));
    }
    let (Some(release), Some(published)) = (
        d.get("release").and_then(Value::as_str),
        d.get("published").and_then(Value::as_str),
    ) else {
        return Some(Err(()));
    };
    match index.store.get(release) {
        Some(r) => Some(Ok(Delayed::Release {
            release,
            published,
            names: &r.names,
        })),
        None => Some(Err(())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_label_keeps_for_the_wait_stays_few_and_spread() {
        let now = parse_iso("2026-12-06T12:00:00Z").unwrap_or(Timestamp(0));
        let at = |d: f64| {
            #[allow(clippy::cast_possible_truncation)]
            let back = (d * 86_400_000_000.0) as i64;
            Timestamp(now.0.saturating_sub(back)).iso()
        };
        let entry = |seen: &[(&str, f64)]| {
            let mut m = Map::new();
            m.insert("since".into(), at(0.1).into());
            m.insert(
                "seen".into(),
                Value::Array(
                    seen.iter()
                        .map(|(r, d)| Value::from(vec![Value::from(*r), Value::from(at(*d))]))
                        .collect(),
                ),
            );
            let mut index = Map::new();
            index.insert("stable".into(), Value::Object(m));
            index
        };
        let names = |index: &Map| -> Vec<String> {
            crate::index::seen_of(index.get("stable").unwrap_or(&Value::Null))
                .into_iter()
                .map(|(r, _)| r)
                .collect()
        };
        // Daily: all kept. Three in one day: the middle one goes. Older than
        // N + 3 days or ahead of the clock: gone.
        let mut ix = entry(&[("a", 4.1), ("b", 3.1), ("c", 2.1), ("d", 1.1)]);
        assert!(!thin_seen(&mut ix, "stable", 3, now));
        assert_eq!(names(&ix), ["a", "b", "c", "d"]);
        let mut ix = entry(&[("a", 2.9), ("b", 2.5), ("c", 2.1), ("d", 1.1)]);
        assert!(thin_seen(&mut ix, "stable", 3, now));
        assert_eq!(names(&ix), ["a", "c", "d"]);
        let mut ix = entry(&[("old", 6.5), ("a", 5.5), ("ahead", -1.0)]);
        assert!(thin_seen(&mut ix, "stable", 3, now));
        assert_eq!(names(&ix), ["a"]);
        // A long wait: at most MAX_SEEN, spread over it.
        let many: Vec<(String, f64)> = (0..40)
            .map(|k| (format!("r{k}"), 39.5 - f64::from(k)))
            .collect();
        let refs: Vec<(&str, f64)> = many.iter().map(|(r, d)| (r.as_str(), *d)).collect();
        let mut ix = entry(&refs);
        assert!(thin_seen(&mut ix, "stable", 30, now));
        let kept = names(&ix);
        assert!(kept.len() <= MAX_SEEN && kept.len() >= 8, "{kept:?}");
        // Spread over the wait, not the ten newest: the oldest kept is
        // about as old as the wait (r15 is 24.5 days old).
        let oldest: Option<u32> = kept
            .first()
            .and_then(|r| r.strip_prefix('r'))
            .and_then(|n| n.parse().ok());
        assert!(oldest.is_some_and(|n| n <= 15), "{kept:?}");
    }

    #[test]
    fn release_names_as_an_update_wait_reads_them() {
        assert_eq!(
            release_parts("nixos-26.05.14561.b349185bb79c"),
            Some(("nixos-26.05.".into(), 14561))
        );
        assert_eq!(
            release_parts("nixos-26.11pre1119549.d5cc68339997"),
            Some(("nixos-26.11pre".into(), 1_119_549))
        );
        assert_eq!(
            release_parts("nixpkgs-26.11pre1119549.d5cc68339997"),
            Some(("nixpkgs-26.11pre".into(), 1_119_549))
        );
        for bad in [
            "nixos-26.05beta1.705e0d8c1b2a",
            "nixos-26.05.14561",
            "nixos-26.05.14561.XYZ",
            "nixos-26.05.14561.ab/..",
            "other-26.05.1.ab",
            "nixos-.05.1.ab",
            "",
        ] {
            assert_eq!(release_parts(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_directory_goes_into_a_url_only_when_plain() {
        assert_eq!(
            release_place(
                "https://releases.nixos.org/nixos/26.05/nixos-26.05.14561.b349185bb79c/packages.json.br"
            ),
            Some((
                "nixos/26.05/".into(),
                "nixos-26.05.14561.b349185bb79c".into()
            ))
        );
        assert_eq!(
            release_place(
                "https://releases.nixos.org/nixpkgs/nixpkgs-26.11pre1.ab/packages.json.br"
            ),
            Some(("nixpkgs/".into(), "nixpkgs-26.11pre1.ab".into()))
        );
        for bad in [
            "https://releases.nixos.org/nixos/../x/nixos-26.05.1.ab/packages.json.br",
            "https://releases.nixos.org/nixos//nixos-26.05.1.ab/packages.json.br",
            "https://releases.nixos.org/nixos/a?b/nixos-26.05.1.ab/packages.json.br",
            "https://releases.nixos.org/nixos-26.05.1.ab/packages.json.br",
            "https://example.org/nixos/26.05/nixos-26.05.1.ab/packages.json.br",
            "https://releases.nixos.org/nixos/26.05/nixos-26.05.1.ab/other",
        ] {
            assert_eq!(release_place(bad), None, "{bad}");
        }
    }

    fn page(objects: &[(&str, &str)], truncated: bool, next: Option<&str>) -> Vec<u8> {
        let mut s = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>nix-releases</Name>"#,
        );
        if let Some(n) = next {
            s.push_str(&format!("<NextMarker>{n}</NextMarker>"));
        }
        s.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
        for (k, t) in objects {
            s.push_str(&format!(
                "<Contents><Key>{k}</Key><LastModified>{t}</LastModified><Size>1</Size></Contents>"
            ));
        }
        s.push_str("<CommonPrefixes><Prefix>nixos/26.05/nixos-26.05.1.ab/</Prefix></CommonPrefixes></ListBucketResult>");
        s.into_bytes()
    }

    fn answer(data: Vec<u8>) -> Result<crate::http::Resp, SourceError> {
        Ok(crate::http::Resp {
            status: 200,
            data,
            url: String::new(),
            last_modified: String::new(),
            date: None,
        })
    }

    #[test]
    fn the_list_is_whole_or_a_failure() {
        let p1 = page(
            &[
                (
                    "nixos/26.05/nixos-26.05.9843.aa",
                    "2026-09-10T01:00:00.000Z",
                ),
                (
                    "nixos/26.05/nixos-26.05.10057.bb",
                    "2026-09-19T04:57:50.000Z",
                ),
                (
                    "nixos/26.05/nixos-26.05beta1.cc",
                    "2026-05-25T00:00:00.000Z",
                ),
                ("nixos/26.05/nixos-26.05.1.ab", "2026-05-30T00:00:00.000Z"),
            ],
            true,
            Some("nixos/26.05/nixos-26.05.10057.bb/"),
        );
        let p2 = page(
            &[(
                "nixos/26.05/nixos-26.05.14561.dd",
                "2026-11-15T16:16:52.000Z",
            )],
            false,
            None,
        );
        let mut asked = Vec::new();
        let mut pages = vec![p2, p1];
        let mut get = |url: &str| {
            asked.push(url.to_string());
            answer(pages.pop().unwrap_or_default())
        };
        let list = list_series("nixos/26.05/", "nixos-26.05.", &mut get);
        let names: Vec<String> = list
            .unwrap_or_default()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        // By counter, not by key order; the beta marker is no release of the series.
        assert_eq!(
            names,
            [
                "nixos-26.05.1.ab",
                "nixos-26.05.9843.aa",
                "nixos-26.05.10057.bb",
                "nixos-26.05.14561.dd"
            ]
        );
        assert!(
            asked
                .get(1)
                .is_some_and(|u| u.ends_with("&marker=nixos%2F26.05%2Fnixos-26.05.10057.bb%2F")),
            "{asked:?}"
        );

        // Dates that fall with a rising counter: no list of releases.
        let mut get = |_: &str| {
            answer(page(
                &[
                    ("nixos/26.05/nixos-26.05.2.ab", "2026-05-30T00:00:00.000Z"),
                    ("nixos/26.05/nixos-26.05.3.ab", "2026-05-29T00:00:00.000Z"),
                ],
                false,
                None,
            ))
        };
        assert!(list_series("nixos/26.05/", "nixos-26.05.", &mut get).is_err());
        // Truncated without a marker, or the same marker again: a failure.
        let mut get = |_: &str| answer(page(&[], true, None));
        assert!(list_series("nixos/26.05/", "nixos-26.05.", &mut get).is_err());
        let mut get = |_: &str| answer(page(&[], true, Some("x")));
        assert!(list_series("nixos/26.05/", "nixos-26.05.", &mut get).is_err());
        // Something else than the list.
        let mut get = |_: &str| answer(b"<html>hello</html>".to_vec());
        assert!(list_series("nixos/26.05/", "nixos-26.05.", &mut get).is_err());
        // A page cut short inside its list, or with an object it cannot read.
        let whole = page(
            &[("nixos/26.05/nixos-26.05.2.ab", "2026-05-30T00:00:00.000Z")],
            false,
            None,
        );
        let cut = whole
            .get(..whole.len().saturating_sub(60))
            .unwrap_or_default()
            .to_vec();
        let mut get = |_: &str| answer(cut.clone());
        assert!(list_series("nixos/26.05/", "nixos-26.05.", &mut get).is_err());
        let odd = String::from_utf8(whole.clone())
            .unwrap_or_default()
            .replace("<LastModified>", "<Modified>");
        let mut get = |_: &str| answer(odd.clone().into_bytes());
        assert!(list_series("nixos/26.05/", "nixos-26.05.", &mut get).is_err());
        // A marker that is no release of the series never reaches a URL.
        for bad in [
            "nixos/26.05/nixos-26.05.2.ab&prefix=x",
            "nixos/26.05/../other",
            "other/nixos-26.05.2.ab/",
            "nixos/26.05/nixos-25.11.2.ab/",
        ] {
            let mut asked = 0;
            {
                let mut get = |_: &str| {
                    asked += 1;
                    answer(page(&[], true, Some(bad)))
                };
                assert!(
                    list_series("nixos/26.05/", "nixos-26.05.", &mut get).is_err(),
                    "{bad}"
                );
            }
            assert_eq!(asked, 1, "{bad}");
        }
        let mut get = |_: &str| {
            answer(page(
                &[("nixos/26.05/nixos-26.05.2.ab", "yesterday")],
                false,
                None,
            ))
        };
        assert!(list_series("nixos/26.05/", "nixos-26.05.", &mut get).is_err());
    }
}
