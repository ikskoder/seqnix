//! The channel's package index (`packages.json`): which version is in the
//! latest release, that is, whether updating helps, and which packages the
//! channel marks insecure.
//!
//! The index is unpacked and read as a stream, and a reduced copy is kept
//! per release (`releases.rs`), named by each channel's entry in
//! `pkgindex.json`. Unpacking has a size and a time limit, and a key of the
//! packages object that is not a string is the source's failure.

use crate::SourceError;
use crate::http::Resp;
use crate::json::{ErrorKind, Map, Value, parse_at_lossy};
use crate::releases::{Names, Release, Store, plain_name};
use crate::text::{clean, is_space};
use crate::time::{Timestamp, parse_iso};

pub const CHANNEL_URL_PREFIX: &str = "https://channels.nixos.org/";

pub fn channel_url(channel: &str) -> String {
    format!("{CHANNEL_URL_PREFIX}{channel}/packages.json.br")
}

/// Where the unpacked index comes from, piece by piece.
pub trait Pieces {
    /// The next piece, None at the end.
    fn next_piece(&mut self) -> Result<Option<Vec<u8>>, SourceError>;
}

/// Pieces of a buffer already in memory (test fixtures, plain JSON).
pub struct InMemory {
    data: Vec<u8>,
    at: usize,
    size: usize,
}

impl InMemory {
    pub fn new(data: Vec<u8>, size: usize) -> Self {
        InMemory {
            data,
            at: 0,
            size: size.max(1),
        }
    }
}

impl Pieces for InMemory {
    fn next_piece(&mut self) -> Result<Option<Vec<u8>>, SourceError> {
        let end = self.at.saturating_add(self.size).min(self.data.len());
        let piece = self.data.get(self.at..end).unwrap_or_default().to_vec();
        self.at = end;
        Ok((!piece.is_empty()).then_some(piece))
    }
}

fn skip(buf: &[u8], mut pos: usize, set: &[u8]) -> usize {
    while buf.get(pos).is_some_and(|b| set.contains(b)) {
        pos = pos.saturating_add(1);
    }
    pos
}

/// Python's `\s*` over text: ASCII whitespace and, in UTF-8, the other
/// characters `str.isspace()` takes.
fn skip_unicode_space(buf: &[u8], mut pos: usize) -> usize {
    loop {
        let rest = buf.get(pos..).unwrap_or_default();
        let head = rest.get(..4.min(rest.len())).unwrap_or_default();
        let c = String::from_utf8_lossy(head).chars().next();
        match c {
            Some(c) if c != '\u{fffd}' && is_space(c) => pos = pos.saturating_add(c.len_utf8()),
            _ => return pos,
        }
    }
}

/// The end of the first `"packages"\s*:\s*\{` in `buf`, if one ends before
/// the end of `buf` (else more input is needed to be sure).
fn packages_start(buf: &[u8]) -> Option<usize> {
    const KEY: &[u8] = b"\"packages\"";
    let mut from = 0usize;
    while let Some(at) = buf
        .get(from..)
        .and_then(|b| b.windows(KEY.len()).position(|w| w == KEY))
    {
        let key_end = from.saturating_add(at).saturating_add(KEY.len());
        let colon = skip_unicode_space(buf, key_end);
        if buf.get(colon) == Some(&b':') {
            let brace = skip_unicode_space(buf, colon.saturating_add(1));
            if buf.get(brace) == Some(&b'{') {
                return Some(brace.saturating_add(1));
            }
        }
        from = from.saturating_add(at).saturating_add(1);
    }
    None
}

/// The most bytes read before the packages object starts, and the largest
/// one entry may be (real entries are a few kB): past these the input is
/// not a package index, and it must not make reading slow.
pub const MAX_PREFIX: usize = 16 << 20;
pub const MAX_ENTRY: usize = 16 << 20;

/// Adds pieces until the unread part of `buf` (from `pos`) has doubled, or
/// the input ends. False when nothing was added. Retrying only after the
/// unread part doubled keeps reading linear in the size of the input.
fn grow(src: &mut dyn Pieces, buf: &mut Vec<u8>, pos: &mut usize) -> Result<bool, SourceError> {
    buf.drain(..(*pos).min(buf.len()));
    *pos = 0;
    let target = buf.len().saturating_mul(2).max(buf.len().saturating_add(1));
    let mut grew = false;
    while buf.len() < target {
        let Some(piece) = src.next_piece()? else {
            break;
        };
        buf.extend_from_slice(&piece);
        grew = true;
    }
    Ok(grew)
}

/// Reads (attribute, entry) pairs from a packages.json stream without
/// holding it whole: the file is 380 MB unpacked.
pub fn stream_packages(
    src: &mut dyn Pieces,
    mut each: impl FnMut(String, Value) -> Result<(), SourceError>,
) -> Result<(), SourceError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let no_section = || SourceError("the package index has no packages section".into());
    loop {
        if let Some(end) = packages_start(&buf).filter(|e| *e < buf.len()) {
            pos = end;
            break;
        }
        if buf.len() > MAX_PREFIX || !grow(src, &mut buf, &mut pos)? {
            return Err(no_section());
        }
    }
    loop {
        loop {
            pos = skip(&buf, pos, b" \n\r\t,");
            if pos < buf.len() {
                break;
            }
            if !grow(src, &mut buf, &mut pos)? {
                return Err(SourceError("the package index is cut short".into()));
            }
        }
        if buf.get(pos) == Some(&b'}') {
            return Ok(());
        }
        let (key, value, end) = loop {
            if let Some(found) = entry_at(&buf, pos)? {
                break found;
            }
            if buf.len().saturating_sub(pos) > MAX_ENTRY {
                return Err(SourceError(format!(
                    "the package index has an entry larger than {} MB",
                    MAX_ENTRY >> 20
                )));
            }
            if !grow(src, &mut buf, &mut pos)? {
                return Err(SourceError(
                    "the package index is cut short in the middle of an entry".into(),
                ));
            }
        };
        pos = end;
        each(key, value)?;
    }
}

fn too_many() -> SourceError {
    SourceError("the package index has an entry larger than this tool reads".into())
}

/// One `key: value` at `pos`: Some when complete, None when more input is
/// needed (also when a value ends exactly at the end of the buffer: a
/// number may go on).
fn entry_at(buf: &[u8], pos: usize) -> Result<Option<(String, Value, usize)>, SourceError> {
    let cut = SourceError("the package index is cut short in the middle of an entry".into());
    let (key, end) = match parse_at_lossy(buf, pos) {
        Ok(found) => found,
        Err(e) if e.kind == ErrorKind::CutShort => return Ok(None),
        Err(e) if e.kind == ErrorKind::TooMany => return Err(too_many()),
        // A key that does not read at all is an entry cut short too.
        Err(_) => return Err(cut),
    };
    let j = skip(buf, end, b" \n\r\t");
    if j >= buf.len() {
        return Ok(None);
    }
    if buf.get(j) != Some(&b':') {
        return Err(SourceError("package index: unexpected format".into()));
    }
    let j = skip(buf, j.saturating_add(1), b" \n\r\t");
    if j >= buf.len() {
        return Ok(None);
    }
    let (value, end2) = match parse_at_lossy(buf, j) {
        Ok(found) => found,
        Err(e) if e.kind == ErrorKind::CutShort => return Ok(None),
        Err(e) if e.kind == ErrorKind::TooMany => return Err(too_many()),
        Err(_) => return Err(cut),
    };
    if end2 >= buf.len() {
        return Ok(None);
    }
    let Value::String(key) = key else {
        return Err(SourceError("package index: unexpected format".into()));
    };
    Ok(Some((key, value, end2)))
}

/// The most attributes kept as marked insecure.
pub const MAX_INSECURE: usize = 5000;

/// The attributes and store names of an unpacked index, and the attributes
/// it marks insecure (sorted, at most [`MAX_INSECURE`]).
pub fn read_index(src: &mut dyn Pieces) -> Result<(Names, Vec<String>), SourceError> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut insecure: Vec<String> = Vec::new();
    stream_packages(src, |attr, entry| {
        let Some(e) = entry.as_object() else {
            return Ok(());
        };
        let Some(name) = e.get("name").and_then(Value::as_str) else {
            return Ok(());
        };
        if attr.chars().count() > 200 || name.chars().count() > 200 {
            return Ok(());
        }
        pairs.push((attr.clone(), name.to_string()));
        if let Some(meta) = e.get("meta").and_then(Value::as_object) {
            let marked = meta.get("insecure") == Some(&Value::Bool(true))
                || meta.get("knownVulnerabilities").is_some_and(Value::truthy);
            if marked {
                insecure.push(attr);
            }
        }
        Ok(())
    })?;
    // As the names: what a line of the kept file could not hold is no
    // attribute of nixpkgs.
    insecure.retain(|a| !a.is_empty() && !a.chars().any(char::is_control));
    insecure.sort();
    insecure.dedup();
    insecure.truncate(MAX_INSECURE);
    let names = Names::from_pairs(pairs)
        .ok_or_else(|| SourceError("the package index is larger than this tool reads".into()))?;
    Ok((names, insecure))
}

/// The release name in the address a channel redirects to:
/// `.../nixos-26.05.13936.ac588ef1c914/packages.json.br`.
pub fn release_of(url: &str) -> Option<String> {
    let path = url.strip_suffix("/packages.json.br")?;
    let last = path.rsplit('/').next()?;
    if last.is_empty() || path.len() == last.len() {
        return None;
    }
    let release = clean(last, 80);
    (!release.is_empty()).then_some(release)
}

/// What syncing a channel needs from outside.
pub struct Net<'a> {
    /// HEAD: the status and the address after redirects.
    pub head: &'a mut dyn FnMut(&str) -> Result<Resp, SourceError>,
    /// GET of the packed index.
    pub get: &'a mut dyn FnMut(&str) -> Result<Resp, SourceError>,
    /// Unpacks a packed index into pieces.
    pub unpack: &'a mut dyn FnMut(Vec<u8>) -> Result<Box<dyn Pieces>, SourceError>,
    /// The time of this run.
    pub now: Timestamp,
    /// Fewer packages than this cannot be the real index.
    pub min_names: usize,
}

/// A channel is asked for its newest release once this many hours have
/// passed since it was last asked, whatever the findings (every 7 days,
/// every day while a critical or high finding was open, let the advice "an
/// update fixes it" lag up to a week and made the timing of the request
/// depend on what is installed). The ask is
/// a HEAD; the index is downloaded only for a release not at hand. 20 and
/// not 24: a daily check that starts a little earlier than yesterday's
/// still asks.
pub const HEAD_EVERY_HOURS: i64 = 20;
const HOUR_MICROS: i64 = 3_600_000_000;

/// Brings one channel's entry up to date; true when it changed. The entry
/// names the release (`release`) and when the channel last answered
/// (`checked`); the release's index is a file of `store`. When asking
/// fails while the copy at hand was confirmed less than
/// [`TRUSTED_DAYS`] ago, that copy is used and `notes` says so: before the
/// daily ask such a copy was not asked about at all, and a CDN that is down
/// for a day must not make every check incomplete.
pub fn sync_channel(
    index: &mut Map,
    store: &mut Store,
    label: &str,
    ch: &str,
    detected: bool,
    net: &mut Net,
    notes: &mut Vec<String>,
) -> Result<bool, SourceError> {
    let now = net.now;
    let mut cur = index
        .get(label)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let known = cur
        .get("release")
        .and_then(Value::as_str)
        .map(str::to_string);
    // A release whose file is gone or does not read is no copy.
    let have = known.as_deref().is_some_and(|r| store.load(r));
    // A time ahead of the clock (the clock moved back) is no time.
    let age = cur
        .get("checked")
        .and_then(Value::as_str)
        .and_then(parse_iso)
        .filter(|t| t.0 <= now.0)
        .map(|t| now.0.saturating_sub(t.0));
    let within = |hours: i64| age.is_some_and(|a| a < hours.saturating_mul(HOUR_MICROS));
    if have && within(HEAD_EVERY_HOURS) {
        return Ok(false);
    }
    let kept = known.as_deref().map(|k| clean(k, 80)).unwrap_or_default();
    // A copy confirmed recently answers while the channel cannot be asked,
    // or while its newer release cannot be downloaded. A channel that says
    // it does not exist is an answer, not trouble asking.
    let trusted = have && within(TRUSTED_DAYS.saturating_mul(24));
    let release = match ask(store, ch, detected, net) {
        Ok(r) => r,
        Err(Asked::NoAnswer(e)) if trusted => {
            notes.push(format!(
                "{label}: could not ask for a newer release ({}), the copy of {kept} is used",
                e.0
            ));
            return Ok(false);
        }
        Err(Asked::NotFetched(newer, e)) if trusted => {
            notes.push(format!(
                "{label}: the newer release {} could not be downloaded ({}), the copy of {kept} is used",
                clean(&newer, 80),
                e.0
            ));
            return Ok(false);
        }
        Err(Asked::NoAnswer(e) | Asked::NotFetched(_, e) | Asked::Answer(e)) => return Err(e),
    };
    // Only what this version keeps: an entry of an older one held the names.
    let mut e = Map::new();
    e.insert("channel".into(), ch.into());
    // The releases this label had as its newest before (`seen`, with the
    // time each became the newest here, `since`): the update wait takes
    // them when they turn N days old instead of downloading them again
    // (delayed.rs, which also thins them). Another channel under the same
    // label has none.
    let same_channel = cur.get("channel").and_then(Value::as_str) == Some(ch);
    let mut seen: Vec<Value> = cur
        .get("seen")
        .and_then(Value::as_array)
        .filter(|_| same_channel)
        .map(<[Value]>::to_vec)
        .unwrap_or_default();
    let since = cur
        .get("since")
        .and_then(Value::as_str)
        .filter(|_| same_channel)
        .map(str::to_string);
    let moved = known.as_deref() != Some(release.as_str());
    // An entry of an older version has no `since`: the last ask stands in.
    let was_since = since
        .clone()
        .or_else(|| {
            cur.get("checked")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .filter(|_| same_channel);
    // Only while the wait is on: nothing else reads them or thins them.
    let waiting = cur.contains_key("delayed");
    if moved
        && waiting
        && let (Some(k), Some(s)) = (known.as_deref(), was_since.as_deref())
    {
        seen.push(Value::from(vec![Value::from(k), Value::from(s)]));
    }
    // A channel that moved back to a release it had: that one is the newest
    // again, not a release seen before.
    seen.retain(|s| {
        s.as_array().and_then(|p| p.first()).and_then(Value::as_str) != Some(release.as_str())
    });
    let since = match since {
        Some(s) if !moved => s,
        _ => now.iso(),
    };
    e.insert("release".into(), release.into());
    e.insert("checked".into(), now.iso().into());
    e.insert("since".into(), since.into());
    if !seen.is_empty() {
        e.insert("seen".into(), Value::Array(seen));
    }
    // The release N days old (delayed.rs) stays as it is: its own file.
    if let Some(d) = cur.remove("delayed") {
        e.insert("delayed".into(), d);
    }
    index.insert(label.into(), Value::Object(e));
    Ok(true)
}

/// How long a copy is used when the channel cannot be asked: the 7 days a
/// copy was used without asking before the daily ask.
pub const TRUSTED_DAYS: i64 = 7;

/// Why the channel gave no release.
enum Asked {
    /// The question did not get through (no connection, an error status).
    NoAnswer(SourceError),
    /// It answered with this release, whose index could not be had.
    NotFetched(String, SourceError),
    /// It answered that there is no such channel, or an answer that cannot
    /// be read.
    Answer(SourceError),
}

/// The channel's newest release, its index brought into `store` when it is
/// not at hand yet.
fn ask(store: &mut Store, ch: &str, detected: bool, net: &mut Net) -> Result<String, Asked> {
    let url = channel_url(ch);
    let head = (net.head)(&url).map_err(Asked::NoAnswer)?;
    let why = if detected {
        " (the name was guessed from the system version: set channels in the settings)"
    } else {
        ""
    };
    if head.status == 404 {
        return Err(Asked::Answer(SourceError(format!(
            "there is no channel {ch}{}",
            if detected {
                why
            } else {
                ": check its name in the settings"
            }
        ))));
    }
    if head.status != 200 {
        return Err(Asked::NoAnswer(SourceError(format!(
            "package index {ch} answered {}{}",
            head.status,
            if detected {
                " (the name was guessed from the system version)"
            } else {
                ""
            }
        ))));
    }
    let Some(release) = release_of(&head.url).filter(|r| plain_name(r)) else {
        return Err(Asked::Answer(SourceError(format!(
            "cannot parse the release name of channel {ch}"
        ))));
    };
    // Another label, the release N days old or a pin may hold it already.
    if !store.load(&release) {
        // The release the HEAD led to, not the channel again: one redirect
        // less, and a channel that moves between the two requests cannot
        // put another release's index under this name.
        let got = store.can_write().and_then(|()| fetch(&head.url, ch, net));
        let put = got.and_then(|(names, insecure)| {
            store.put(Release {
                name: release.clone(),
                insecure,
                names,
            })
        });
        if let Err(e) = put {
            return Err(Asked::NotFetched(release, e));
        }
    }
    Ok(release)
}

/// The index at `url` (a release's `packages.json.br`), read whole; `what`
/// names it in errors (a channel or a release).
pub fn fetch(url: &str, what: &str, net: &mut Net) -> Result<(Names, Vec<String>), SourceError> {
    let r = (net.get)(url)?;
    if r.status != 200 {
        return Err(SourceError(format!(
            "the package index of {what} answered {}",
            r.status
        )));
    }
    let mut pieces = (net.unpack)(r.data)?;
    let (names, insecure) = read_index(pieces.as_mut())?;
    if names.len() < net.min_names {
        return Err(SourceError(format!(
            "the package index of {what} has only {} packages",
            names.len()
        )));
    }
    Ok((names, insecure))
}

/// The index as the matching reads it: the entries of `pkgindex.json` and
/// the releases at hand. A label counts as a channel only through its
/// newest release ([`Index::labels`]): the release N days old and a pin are
/// read for what they hold, never for an insecure mark or "an update fixes
/// it".
#[derive(Clone, Copy)]
pub struct Index<'a> {
    pub meta: &'a Map,
    pub store: &'a Store,
}

impl<'a> Index<'a> {
    /// A label's entry.
    pub fn entry(&self, label: &str) -> Option<&'a Value> {
        self.meta.get(label).filter(|v| v.as_object().is_some())
    }

    /// The newest release of a label, when its index is at hand.
    pub fn newest(&self, label: &str) -> Option<&'a Release> {
        let name = self.entry(label)?.get("release")?.as_str()?;
        self.store.get(name)
    }

    /// The labels whose newest release is at hand, in the order of the file.
    pub fn labels(&self) -> Vec<&'a str> {
        self.meta
            .iter()
            .filter(|(k, _)| self.newest(k).is_some_and(|r| !r.names.is_empty()))
            .map(|(k, _)| k)
            .collect()
    }
}

/// Every release the entries name: each newest and each release N days old.
pub fn releases_named(meta: &Map) -> Vec<String> {
    let mut out = Vec::new();
    for (_, e) in meta.iter() {
        let delayed = e.get("delayed").and_then(|d| d.get("release"));
        for r in [e.get("release"), delayed]
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            out.push(r.to_string());
        }
    }
    out
}

/// The releases a label had as its newest and keeps for the update wait
/// (`seen`), of the labels whose wait is on: their files stay in the
/// store. Never a pin: what the store keeps for the wait comes from the
/// channels only, so it does not depend on the lock (strict privacy).
pub fn wait_pool(meta: &Map) -> Vec<String> {
    let mut out = Vec::new();
    for (_, e) in meta.iter() {
        if e.get("delayed").is_some() {
            out.extend(seen_of(e).into_iter().map(|(r, _)| r));
        }
    }
    out
}

/// The releases a label's entry had as its newest, with the time each
/// became the newest (`seen`), older first; entries that do not read are
/// left out.
pub fn seen_of(entry: &Value) -> Vec<(String, String)> {
    entry
        .get("seen")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let p = s.as_array()?;
            let r = p.first()?.as_str()?;
            let at = p.get(1)?.as_str()?;
            Some((r.to_string(), at.to_string()))
        })
        .collect()
}

/// Brings the index copy of every configured channel up to date. Returns
/// whether the copy changed (the caller saves it then, also when an error
/// is returned with it), the notes of copies used without an answer
/// ([`sync_channel`]) and the failures, one per channel.
pub fn sync_index(
    index: &mut Map,
    store: &mut Store,
    channels: &Map,
    net: &mut Net,
) -> (bool, Vec<String>, Result<(), SourceError>) {
    let mut changed = false;
    let mut notes = Vec::new();
    let wanted: Vec<(String, String, bool)> = channels
        .iter()
        .filter_map(|(label, c)| {
            let ch = c
                .get("channel")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?;
            let detected = c.get("detected").is_some_and(Value::truthy);
            Some((label.to_string(), ch.to_string(), detected))
        })
        .collect();
    if wanted.is_empty() {
        return (
            false,
            notes,
            Err(SourceError(
                "no channel to check: set channels in the settings".into(),
            )),
        );
    }
    let stale: Vec<String> = index
        .iter()
        .map(|(k, _)| k.to_string())
        .filter(|k| k != "schema" && !wanted.iter().any(|(l, _, _)| l == k))
        .collect();
    for label in stale {
        index.remove(&label); // a channel that is no longer configured
        changed = true;
    }
    let mut failed = Vec::new();
    for (label, ch, detected) in &wanted {
        // A copy made from another channel under the same label answers for
        // a release nobody asked about. It is not a stale copy, it is no copy.
        let other = index.get(label).is_some_and(|v| {
            let v_ch = v.as_object().and_then(|m| m.get("channel"));
            v_ch.and_then(Value::as_str) != Some(ch.as_str())
        });
        if other {
            index.remove(label);
            changed = true;
        }
        // One channel that cannot be fetched must not cost the others.
        match sync_channel(index, store, label, ch, *detected, net, &mut notes) {
            Ok(true) => changed = true,
            Ok(false) => {}
            Err(e) => failed.push(format!("{label}: {e}")),
        }
    }
    if changed {
        index.insert("schema".into(), Value::from(crate::kev::SCHEMA));
    }
    let result = if failed.is_empty() {
        Ok(())
    } else {
        Err(SourceError(failed.join("; ")))
    };
    (changed, notes, result)
}

/// More than the real index unpacks to (380 MB) with room to grow.
pub const MAX_UNPACKED: u64 = 1 << 30;
const UNPACK_SECONDS: u64 = 300;

/// The output of an unpacking program as pieces. Its exit code is not
/// looked at: output that ends early is already
/// "cut short", and once the index has been read whole nothing it says
/// afterwards changes the result.
struct Unpacking(crate::process::Stream);

impl Pieces for Unpacking {
    fn next_piece(&mut self) -> Result<Option<Vec<u8>>, SourceError> {
        use crate::process::RunError;
        self.0.next_piece().map_err(|e| {
            SourceError(match e {
                RunError::TooLarge => format!(
                    "the package index unpacks into more than {} MB",
                    MAX_UNPACKED >> 20
                ),
                RunError::Timeout => format!(
                    "unpacking the package index took longer than {UNPACKING} s",
                    UNPACKING = UNPACK_SECONDS
                ),
                _ => "the package index could not be unpacked".into(),
            })
        })
    }
}

/// Runs `cmd` with `data` as its input and gives its output as pieces.
pub fn unpack_with(cmd: &[&str], data: Vec<u8>) -> Result<Box<dyn Pieces>, SourceError> {
    use crate::process::{Job, RunError, Stream};
    let mut job = Job::new(cmd, std::time::Duration::from_secs(UNPACK_SECONDS));
    job.input = Some(std::sync::Arc::new(data));
    job.env = Some(Vec::new());
    job.max_output = MAX_UNPACKED;
    let name = cmd
        .first()
        .map_or("", |p| p.rsplit('/').next().unwrap_or(p));
    match Stream::start(&job) {
        Ok(s) => Ok(Box::new(Unpacking(s))),
        Err(RunError::NotFound) => Err(SourceError(format!("program {name} not found"))),
        Err(_) => Err(SourceError(format!("{name} could not be started"))),
    }
}

/// The packed index as pieces: through `brotli -dc` (`SEQNIX_BROTLI`, an
/// absolute path the Nix package sets, else PATH). Under test fixtures a
/// body that is plain JSON is read as it is, so the tests need no brotli.
pub fn unpack(data: Vec<u8>) -> Result<Box<dyn Pieces>, SourceError> {
    let fixtures = std::env::var_os("SEQNIX_TEST_FIXTURES").is_some_and(|v| !v.is_empty());
    if fixtures && data.first() == Some(&b'{') {
        return Ok(Box::new(InMemory::new(data, 1 << 20)));
    }
    let prog = crate::process::find_program("SEQNIX_BROTLI", "brotli")
        .ok_or_else(|| SourceError("program brotli not found".into()))?;
    let prog = prog.to_string_lossy().into_owned();
    unpack_with(&[prog.as_str(), "-dc"], data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program by absolute path, as the tool passes them: the job's empty
    /// environment has no PATH, and the Nix build sandbox has no /usr/bin.
    fn program(name: &str) -> String {
        crate::process::find_program("SEQNIX_TEST_UNSET", name)
            .map_or_else(|| name.to_string(), |p| p.to_string_lossy().into_owned())
    }

    #[test]
    fn through_a_program() {
        let doc = br#"{"version":2,"packages":{"a":{"name":"a-1","meta":{"insecure":true}},"b":{"name":"b-2"}}}"#;
        let (cat, head) = (program("cat"), program("head"));
        let read = unpack_with(&[&cat], doc.to_vec()).and_then(|mut p| read_index(p.as_mut()));
        let (names, insecure) = read.unwrap_or_default();
        assert_eq!(names.len(), 2);
        assert_eq!(insecure, vec!["a".to_string()]);
        // A program that stops early leaves the index cut short.
        let cut = unpack_with(&[&head, "-c", "40"], doc.to_vec())
            .and_then(|mut p| read_index(p.as_mut()));
        assert!(cut.is_err_and(|e| e.0.contains("cut short")));
        let missing = unpack_with(&["/nonexistent/brotli", "-dc"], Vec::new()).map(|_| ());
        assert_eq!(missing, Err(SourceError("program brotli not found".into())));
    }

    #[test]
    fn release_names() {
        assert_eq!(
            release_of(
                "https://releases.nixos.org/nixos/26.05/nixos-26.05.13936.ac588ef1c914/packages.json.br"
            ),
            Some("nixos-26.05.13936.ac588ef1c914".into())
        );
        assert_eq!(
            release_of("https://releases.nixos.org/packages.json.br"),
            Some("releases.nixos.org".into())
        );
        assert_eq!(release_of("packages.json.br"), None);
        assert_eq!(release_of("https://x/a.br"), None);
    }
}
