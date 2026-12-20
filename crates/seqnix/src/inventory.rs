//! What is installed, per root.
//!
//! Three roots, because /run/current-system is not what is running after a
//! switch (the kernel and long-lived processes are still the booted ones),
//! and after a boot-only rebuild the fix is built but not active until a
//! reboot.

use crate::SourceError;
use crate::json::{Map, Value};
use crate::process::run;
use crate::store::{AUX_OUTPUTS, PNAME_ALIAS, parse_store_name, store_name};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const ROOTS: [(&str, &str); 3] = [
    ("current", "/run/current-system"),
    ("booted", "/run/booted-system"),
    ("next", "/nix/var/nix/profiles/system"),
];

pub fn root_text(label: &str) -> &'static str {
    match label {
        "current" => "in the active system",
        "booted" => "in the booted system (until reboot)",
        "next" => "in the built generation (after reboot)",
        _ => "",
    }
}

/// Where one installed version was found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Slot {
    pub roots: BTreeSet<String>,
    pub paths: BTreeSet<String>,
}

/// pname -> version -> where.
pub type Inventory = BTreeMap<String, BTreeMap<String, Slot>>;

/// The installed packages, the resolved path of each root, and per root the
/// top-level package sets (`system-path`, `home-manager-path`) with the
/// paths that hold the service units (`UNIT_HOLDERS`).
#[derive(Debug, Default)]
pub struct Installed {
    pub inv: Inventory,
    pub resolved: BTreeMap<String, String>,
    pub tops: BTreeMap<String, Vec<String>>,
}

/// Adds the store paths of one root.
pub fn add_root(found: &mut Installed, label: &str, paths: &[String]) {
    let tops = found.tops.entry(label.to_string()).or_default();
    for p in paths {
        let name = store_name(p).unwrap_or(p.as_str());
        if matches!(name, "system-path" | "home-manager-path")
            || (UNIT_HOLDERS.contains(&name) && store_name(p).is_some())
        {
            tops.push(p.clone());
        }
        let Some(parsed) = parse_store_name(name) else {
            continue;
        };
        // Documentation of a vulnerable program is not a running program.
        if AUX_OUTPUTS.contains(&parsed.output.as_str()) {
            continue;
        }
        let alias = PNAME_ALIAS
            .iter()
            .find(|(from, _)| *from == parsed.pname)
            .map_or(parsed.pname.as_str(), |(_, to)| to);
        for pn in BTreeSet::from([parsed.pname.as_str(), alias]) {
            let slot = found
                .inv
                .entry(pn.to_string())
                .or_default()
                .entry(parsed.version.clone())
                .or_default();
            slot.roots.insert(label.to_string());
            slot.paths.insert(p.clone());
        }
    }
}

/// nix-store: the system's own, else the first on PATH.
pub fn nix_store() -> String {
    let fixed = "/run/current-system/sw/bin/nix-store";
    if Path::new(fixed).exists() {
        return fixed.into();
    }
    crate::process::find_program("SEQNIX_NIX_STORE", "nix-store")
        .map_or_else(|| "nix-store".into(), |p| p.to_string_lossy().into_owned())
}

/// Reads the inventory of the running machine, or with
/// `SEQNIX_TEST_INVENTORY` the list of store paths in that file as the
/// current system. `min_packages` is the size below which the list cannot
/// be the real one (not applied to a test list).
pub fn read_inventory(min_packages: usize) -> Result<Installed, SourceError> {
    let mut found = Installed::default();
    let fake = std::env::var("SEQNIX_TEST_INVENTORY")
        .ok()
        .filter(|f| !f.is_empty());
    let mut seen: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (label, link) in ROOTS {
        let paths = if let Some(fake) = &fake {
            if label != "current" {
                continue;
            }
            let text = std::fs::read_to_string(fake)
                .map_err(|e| SourceError(format!("cannot read the package list: {e}")))?;
            found.resolved.insert(label.into(), fake.clone());
            text.lines()
                .map(|l| l.trim_matches(crate::text::is_space).to_string())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
        } else {
            let Ok(real) = std::fs::canonicalize(link) else {
                continue;
            };
            let real = real.to_string_lossy().into_owned();
            if seen.contains_key(&real) {
                continue; // the same generation as a root already read
            }
            found.resolved.insert(label.into(), real.clone());
            let out = run(
                &[&nix_store(), "-qR", &real],
                Duration::from_secs(120),
                &[0],
            )?;
            let paths: Vec<String> = out.split_whitespace().map(str::to_string).collect();
            seen.insert(real, paths.clone());
            paths
        };
        add_root(&mut found, label, &paths);
    }
    if !found.resolved.contains_key("current") {
        return Err(SourceError("/run/current-system not found".into()));
    }
    if fake.is_none() && found.inv.len() < min_packages {
        return Err(SourceError(format!(
            "only {} packages found in the system, that cannot be right",
            found.inv.len()
        )));
    }
    Ok(found)
}

/// `/nix/store/<32>-linux-(\d+\.\d+(?:\.\d+)?)` searched in a path, read
/// like the running kernel's release (`kernel_release`), so the two compare.
fn linux_version(path: &str) -> Option<String> {
    let mut from = 0usize;
    while let Some(at) = path.get(from..).and_then(|p| p.find("/nix/store/")) {
        let start = from.saturating_add(at);
        let rest = path.get(start.saturating_add(11)..).unwrap_or_default();
        let hash_ok = rest.get(..32).is_some_and(|h| {
            h.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        });
        if hash_ok
            && let Some(v) = rest.get(32..).and_then(|r| r.strip_prefix("-linux-"))
            && let Some(found) = kernel_release(v)
        {
            return Some(found);
        }
        from = start.saturating_add(1);
    }
    None
}

/// `^(\d+\.\d+(?:\.\d+)?(?:-rc\d+)?)`: two or three ASCII number parts at
/// the start, and `-rcN` right after them: a release candidate is before its
/// release (`6.19-rc3` < `6.19`), not the release.
pub fn leading_version(s: &str) -> Option<String> {
    let mut parts = Vec::new();
    let mut rest = s;
    for _ in 0..3 {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            break;
        }
        rest = rest.get(digits.len()..).unwrap_or_default();
        parts.push(digits);
        match rest.strip_prefix('.') {
            Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) && parts.len() < 3 => rest = r,
            _ => break,
        }
    }
    if parts.len() < 2 {
        return None;
    }
    let mut out = parts.join(".");
    if let Some(n) = rest.strip_prefix("-rc") {
        let digits: String = n.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            out.push_str("-rc");
            out.push_str(&digits);
        }
    }
    Some(out)
}

/// The running kernel's release (`/proc/sys/kernel/osrelease`) as the store
/// names it: `6.19.0-rc3` is `6.19-rc3` and `6.19.0` is `6.19`, the first
/// release of a series in nixpkgs.
pub fn kernel_release(s: &str) -> Option<String> {
    let v = leading_version(s)?;
    let (main, rc) = match v.split_once("-rc") {
        Some((m, r)) => (m, Some(r)),
        None => (v.as_str(), None),
    };
    let main = match main.strip_suffix(".0") {
        Some(m) if m.matches('.').count() == 1 => m,
        _ => main,
    };
    Some(match rc {
        Some(r) => format!("{main}-rc{r}"),
        None => main.to_string(),
    })
}

/// The kernel version of each root, and of the running kernel as "booted".
/// `SEQNIX_TEST_KERNEL` stands for every root's kernel and is read the way
/// the running kernel's release is.
pub fn kernel_versions(resolved: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let fake = std::env::var("SEQNIX_TEST_KERNEL")
        .ok()
        .filter(|f| !f.is_empty())
        .map(|f| kernel_release(&f).unwrap_or(f));
    for (label, real) in resolved {
        if let Some(f) = &fake {
            out.insert(label.clone(), f.clone());
            continue;
        }
        let Ok(k) = std::fs::canonicalize(Path::new(real).join("kernel")) else {
            continue;
        };
        if let Some(v) = linux_version(&k.to_string_lossy()) {
            out.insert(label.clone(), v);
        }
    }
    if fake.is_none() {
        // The running kernel is the authority for what is booted.
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        if let Some(v) = kernel_release(release.trim())
            && (resolved.contains_key("booted") || out.get("current") != Some(&v))
        {
            out.insert("booted".into(), v);
        }
    }
    out
}

/// Generations read for "present in N generations": the newest this many.
pub const GEN_SCAN: usize = 80;
/// After this many generations that could not be read, stop trying: each
/// try may wait a minute for nix-store.
pub const GEN_MAX_FAILS: u32 = 3;

/// Libraries linked by nearly everything: asking "who uses it" is
/// pointless and slow.
pub const SYSTEM_WIDE: [&str; 21] = [
    "glibc", "openssl", "zlib", "systemd", "bash", "xz", "bzip2", "zstd", "expat", "glib", "dbus",
    "curl", "sqlite", "libxml2", "pcre2", "ncurses", "readline", "gcc", "libpng", "freetype",
    "linux",
];

type GenContent = Option<(String, HashMap<String, BTreeSet<String>>)>;

/// What one check has read of the system generations and of the top
/// package sets, so each is read once per check.
#[derive(Debug, Default)]
pub struct Seen {
    /// Where the system generations are, None when not to look (a test
    /// under fixtures must not depend on the machine it runs on).
    pub profiles: Option<PathBuf>,
    gens: HashMap<String, GenContent>,
    gen_fails: u32,
    /// The reference graph of the top-level package sets, by the sets: read
    /// once per check (`nix-store -q --graph`), however many findings and
    /// versions are asked about.
    graphs: HashMap<Vec<String>, Graph>,
    /// nix-store failed once in this check: users are not asked again
    /// until the next one, so a hanging daemon costs one timeout, not one
    /// per finding.
    users_failed: bool,
    /// What earlier checks read of the generations, kept in the cache
    /// directory ([`GEN_KEPT`]): a generation never changes, so its
    /// `nix-store -qR` is asked once, not at every check. By generation link
    /// and the store path it leads to, then by package name: the date and
    /// the versions of the names asked about so far.
    kept: Option<Map>,
    /// The kept entries this check used or added; the others (collected
    /// generations) are dropped when it is saved.
    kept_used: BTreeSet<String>,
    kept_changed: bool,
}

/// The kept reading of the generations, in the cache directory.
pub const GEN_KEPT: &str = "generations.json";

impl Seen {
    /// `SEQNIX_TEST_GENERATIONS`, none under `SEQNIX_TEST_FIXTURES`, else
    /// `/nix/var/nix/profiles`.
    pub fn from_env() -> Seen {
        let set = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
        let profiles = match set("SEQNIX_TEST_GENERATIONS") {
            Some(p) => Some(PathBuf::from(p)),
            None if set("SEQNIX_TEST_FIXTURES").is_some() => None,
            None => Some(PathBuf::from("/nix/var/nix/profiles")),
        };
        Seen {
            profiles,
            ..Seen::default()
        }
    }
}

impl Seen {
    fn kept_map(&mut self) -> &mut Map {
        self.kept.get_or_insert_with(|| {
            // Anything that cannot be read is nothing kept: read again.
            crate::state::load_json(&crate::state::cache_dir().join(GEN_KEPT), Value::Null)
                .ok()
                .and_then(|v| v.get("gens").and_then(Value::as_object).cloned())
                .unwrap_or_default()
        })
    }

    /// The date and versions of `pname` kept for one generation, when that
    /// name was asked about before.
    fn kept_versions(&mut self, key: &str, pname: &str) -> Option<(String, Vec<String>)> {
        let entry = self.kept_map().get(key)?.as_object()?.clone();
        let when = entry.get("when")?.as_str()?.to_string();
        let versions = entry.get("p")?.get(pname)?.as_array()?;
        let versions: Option<Vec<String>> = versions
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect();
        let versions = versions?;
        self.kept_used.insert(key.to_string());
        Some((when, versions))
    }

    fn keep_versions(&mut self, key: String, pname: &str, when: &str, versions: &BTreeSet<String>) {
        let map = self.kept_map();
        let mut entry = map
            .get(&key)
            .and_then(Value::as_object)
            .filter(|e| e.get("when").and_then(Value::as_str) == Some(when))
            .cloned()
            .unwrap_or_default();
        entry.insert("when".into(), when.into());
        let mut p = entry
            .get("p")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        p.insert(
            pname.to_string(),
            Value::Array(versions.iter().map(|v| Value::from(v.as_str())).collect()),
        );
        entry.insert("p".into(), Value::Object(p));
        map.insert(key.clone(), Value::Object(entry));
        self.kept_used.insert(key);
        self.kept_changed = true;
    }

    /// Writes what this check kept of the generations, without the ones it
    /// no longer saw. Nothing when it did not look. A failure costs only
    /// the next check's time: this is a decoration.
    pub fn save_kept(&mut self) {
        if self.kept.is_none() {
            return;
        }
        let used = std::mem::take(&mut self.kept_used);
        let changed = self.kept_changed;
        let map = self.kept_map();
        let gone: Vec<String> = map
            .iter()
            .map(|(k, _)| k.to_string())
            .filter(|k| !used.contains(k))
            .collect();
        for k in &gone {
            map.remove(k);
        }
        if !changed && gone.is_empty() {
            return;
        }
        let mut doc = Map::new();
        doc.insert("gens".into(), Value::Object(map.clone()));
        let _ = crate::state::save_json(
            &crate::state::cache_dir().join(GEN_KEPT),
            &Value::Object(doc),
        );
    }
}

/// `^system-(\d+)-link(\.txt)?$` (where `$` also takes a final newline):
/// the generation number and whether it is a list of store paths. Only
/// ASCII digits and numbers that fit a signed 64-bit integer: Nix numbers generations from
/// one upwards.
fn generation_name(name: &str) -> Option<(i64, bool)> {
    let body = name.strip_suffix('\n').unwrap_or(name);
    let rest = body.strip_prefix("system-")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let num = rest.get(..digits)?.parse::<i64>().ok()?;
    match rest.get(digits..)? {
        "-link" => Some((num, false)),
        "-link.txt" => Some((num, true)),
        _ => None,
    }
}

/// `datetime.fromtimestamp(os.lstat(path).st_mtime, utc).strftime("%Y-%m-%d")`.
fn link_date(path: &str) -> Option<String> {
    let modified = std::fs::symlink_metadata(path).ok()?.modified().ok()?;
    let micros = match modified.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_micros()).ok()?,
        Err(e) => 0i64.checked_sub(i64::try_from(e.duration().as_micros()).ok()?)?,
    };
    // `strftime("%Y-%m-%d")` writes the year without padding, and
    // `fromtimestamp` fails outside the years 1 to 9999: unread then.
    let iso = crate::time::Timestamp(micros).iso();
    let date = iso.split('T').next()?.to_string();
    let year: i64 = date.rsplitn(3, '-').nth(2)?.parse().ok()?;
    (1..=9999).contains(&year).then_some(date)
}

/// The packages of one generation: pname -> versions, with the inventory's
/// own rules (no documentation outputs, aliases resolved).
fn read_generation(path: &str, is_list: bool) -> Result<GenContent, SourceError> {
    let text = if is_list {
        std::fs::read_to_string(path)
            .map_err(|_| SourceError("a generation list cannot be read".into()))?
    } else {
        let real = std::fs::canonicalize(path)
            .map_or_else(|_| path.to_string(), |p| p.to_string_lossy().into_owned());
        run(&[&nix_store(), "-qR", &real], Duration::from_secs(60), &[0])?
    };
    let when = link_date(path).ok_or_else(|| SourceError("no date".into()))?;
    let mut found: HashMap<String, BTreeSet<String>> = HashMap::new();
    for n in text.split(crate::text::is_space).filter(|n| !n.is_empty()) {
        let Some(parsed) = parse_store_name(store_name(n).unwrap_or(n)) else {
            continue;
        };
        if AUX_OUTPUTS.contains(&parsed.output.as_str()) {
            continue;
        }
        let alias = PNAME_ALIAS
            .iter()
            .find(|(from, _)| *from == parsed.pname)
            .map_or(parsed.pname.as_str(), |(_, to)| to);
        for pn in BTreeSet::from([parsed.pname.as_str(), alias]) {
            found
                .entry(pn.to_string())
                .or_default()
                .insert(parsed.version.clone());
        }
    }
    Ok(Some((when, found)))
}

/// In which system generations still on disk an affected version was
/// present: "since when have I been running this". The generation's link
/// time is when it was built, the earliest the code could have run here.
/// `affects(version)` decides, so an older version that is just as
/// affected counts too. Only the newest `GEN_SCAN` are read and collected
/// ones are gone, so the window can only be understated. A generation that
/// cannot be read is skipped and counted: this is one informational line
/// and never costs a check, so there is no error, only None.
pub fn exposure(pname: &str, affects: &dyn Fn(&str) -> bool, seen: &mut Seen) -> Option<Value> {
    let prof = seen.profiles.clone()?;
    let prof_s = prof.to_string_lossy().into_owned();
    let mut gens: Vec<(i64, String, bool)> = Vec::new();
    for entry in std::fs::read_dir(&prof).ok()? {
        let entry = entry.ok()?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if let Some((num, is_list)) = generation_name(&name) {
            // os.path.join
            let path = if prof_s.ends_with('/') {
                format!("{prof_s}{name}")
            } else {
                format!("{prof_s}/{name}")
            };
            gens.push((num, path, is_list));
        }
    }
    gens.sort();
    let skipped = gens.len().saturating_sub(GEN_SCAN);
    let scanned = gens.get(skipped..).unwrap_or_default();
    let first_kept = scanned.first()?.0;
    let mut hits: Vec<(i64, String)> = Vec::new();
    let mut unread = 0usize;
    for (num, path, is_list) in scanned {
        // A link into the store: read before, in this check or an earlier one.
        let key = (!*is_list)
            .then(|| std::fs::canonicalize(path).ok())
            .flatten()
            .map(|real| format!("{path}\n{}", real.to_string_lossy()));
        if let Some(key) = &key
            && seen.kept_map().contains_key(key)
        {
            // Still there: kept even when it cannot be read again now.
            seen.kept_used.insert(key.clone());
        }
        if let Some(key) = &key
            && let Some((when, versions)) = seen.kept_versions(key, pname)
        {
            if versions.iter().any(|v| affects(v)) {
                hits.push((*num, when));
            }
            continue;
        }
        if !seen.gens.contains_key(path) && seen.gen_fails >= GEN_MAX_FAILS {
            seen.gens.insert(path.clone(), None);
        }
        if !seen.gens.contains_key(path) {
            // Remembered, so a slow failure is paid once per check, not once per finding.
            let content = read_generation(path, *is_list).unwrap_or_else(|_| {
                seen.gen_fails = seen.gen_fails.saturating_add(1);
                None
            });
            seen.gens.insert(path.clone(), content);
        }
        let Some(Some((when, found))) = seen.gens.get(path) else {
            unread = unread.saturating_add(1);
            continue;
        };
        let (when, versions) = (when.clone(), found.get(pname).cloned().unwrap_or_default());
        if versions.iter().any(|v| affects(v)) {
            hits.push((*num, when.clone()));
        }
        if let Some(key) = key {
            seen.keep_versions(key, pname, &when, &versions);
        }
    }
    let int = |n: usize| Value::from(i64::try_from(n).unwrap_or(i64::MAX));
    let mut out = Map::new();
    out.insert("gens".into(), int(hits.len()));
    out.insert("of".into(), int(scanned.len()));
    out.insert("unread".into(), int(unread));
    out.insert("skipped".into(), int(skipped));
    if let (Some(first), Some(last)) = (hits.first(), hits.last()) {
        out.insert("first".into(), Value::from(first.0));
        out.insert("last".into(), Value::from(last.0));
        out.insert("since".into(), first.1.as_str().into());
        out.insert("until".into(), last.1.as_str().into());
        out.insert("oldest_kept".into(), Value::from(first_kept));
    }
    Some(Value::Object(out))
}

/// What the users of a finding depend on: the top-level package sets of
/// every root, the store paths of its installed versions, its rows (name,
/// version and verdict, which decide what counts as affected) and its own
/// name (users_of leaves it out of the answer). While this digest stays
/// the same, `users_of` would answer the same, so a finding keeps what it
/// stored (`users_basis`) and no nix-store call is made.
pub fn users_basis(
    tops: &BTreeMap<String, Vec<String>>,
    paths: &BTreeSet<String>,
    rows: &[String],
) -> String {
    // The set users_of itself reads: a reboot that makes "booted" the same
    // generation as "current" does not change it.
    let all: BTreeSet<&str> = tops.values().flatten().map(String::as_str).collect();
    // Raise when users_of answers differently for the same input.
    let mut text = String::from("users-v2\n");
    for t in all {
        text.push_str(t);
        text.push('\n');
    }
    text.push('\n');
    for p in paths {
        text.push_str(p);
        text.push('\n');
    }
    text.push('\n');
    for r in rows {
        text.push_str(r);
        text.push('\n');
    }
    crate::hash::hex(&crate::hash::sha256(text.as_bytes()))
}

/// The store paths that hold the system's service units: NixOS links its
/// system and user units from `system-units` and `user-units`, home-manager
/// its user units from `home-manager-files`. Asked about with the package
/// sets, so the graph also holds what the services run.
pub const UNIT_HOLDERS: [&str; 3] = ["system-units", "user-units", "home-manager-files"];

/// A path that every unit refers to (the default `PATH` of a NixOS unit:
/// coreutils, findutils, grep, sed, systemd; the locales and the time zone
/// data) says nothing about what a service runs: on a desktop of 2026-12-05
/// seven paths were referred to by 98 or 99 of 99 units, the next by 7. A
/// path that more than half of the units refer to directly is no carrier,
/// once there are this many units (below, half is a few services that
/// happen to share a program).
const COMMON_FROM_UNITS: usize = 10;

/// A path that refers directly to this many paths, most of which a top-level
/// set refers to directly too, is a view of the installed packages (the man
/// pages that `mandb.service` indexes: 181 of 181), not what a service
/// runs. On the same desktop the next carriers had at most 20 of 68 (the
/// settings the display manager runs), open-webui 0 of 319.
const VIEW_FROM_REFS: usize = 20;

/// The references among the paths of the top-level package sets' closure,
/// from one `nix-store -q --graph` (instead of one
/// `--referrers-closure` per store path asked about, which reads the whole
/// store's database each time, and one `--references` per set; about 30 s
/// of nix-store after a system update, the graph takes about 0.2 s on
/// a desktop system). Paths are kept by their name in the store (`<hash>-<name>`)
/// and numbered.
#[derive(Debug, Default)]
pub struct Graph {
    ids: HashMap<String, u32>,
    /// By path: the paths that refer to it.
    referrers: Vec<Vec<u32>>,
    /// The programs: what a top-level set refers to directly, with their
    /// package names.
    direct: HashMap<u32, String>,
    /// The services by number: the unit's name (`open-webui.service`), or
    /// the package name of a package whose own units the system links
    /// (`systemd.packages`: upower, cups).
    services: Vec<String>,
    /// By path: the services it is a carrier of, what a service runs (see
    /// `Graph::parse`). A service uses a path when the path is in the
    /// closure of one of its carriers.
    carries: HashMap<u32, Vec<u32>>,
    /// The programs and the services that reach a path, once a check per
    /// path.
    reached: HashMap<u32, (BTreeSet<u32>, BTreeSet<u32>)>,
}

/// What uses one store path: the programs' package names and the services'
/// names.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Users {
    pub programs: BTreeSet<String>,
    pub services: BTreeSet<String>,
}

impl Graph {
    fn id(&mut self, name: &str) -> Option<u32> {
        // Older nix wrote whole store paths as the ids.
        let name = name.strip_prefix("/nix/store/").unwrap_or(name);
        if let Some(i) = self.ids.get(name) {
            return Some(*i);
        }
        let i = u32::try_from(self.referrers.len()).ok()?;
        self.ids.insert(name.to_string(), i);
        self.referrers.push(Vec::new());
        Some(i)
    }

    /// Reads the output of `nix-store -q --graph`: an edge
    /// `"<reference>" -> "<referrer>" [...];` a line. None when a line that
    /// starts like an edge does not read as one, or no edge at all reaches
    /// a top-level set: that is no graph of these sets.
    ///
    /// The services come from the unit holders among `tops`: what
    /// `system-units` and `user-units` link that is named `unit-*.service`
    /// is a NixOS unit, what `home-manager-files` links that is named
    /// `*.service` (not `hm_*`, its other files) a home-manager unit, and
    /// any other package the first two link is a package whose own units
    /// run. A unit's carriers are what it refers to directly, and what its
    /// scripts (`unit-script-*`) refer to directly, except: the sets, the
    /// unit holders and other units, the restart and reload triggers
    /// (`X-Restart-Triggers-*`: a unit restarts when its D-Bus or udev
    /// configuration changes, it does not run it), a path whose closure
    /// holds a top-level set (the home-manager generation that
    /// `home-manager-<user>.service` activates holds every program it
    /// installs), a path common to the units (`COMMON_FROM_UNITS`), and a
    /// view of the installed packages (`VIEW_FROM_REFS`). A package with
    /// units of its own is no carrier when it is a set's, a view or common
    /// to the units either: systemd ships units and every unit refers to it.
    pub fn parse(dot: &str, tops: &[String]) -> Option<Graph> {
        let mut g = Graph::default();
        let mut edges: Vec<(u32, u32)> = Vec::new();
        for line in dot.lines() {
            let Some(rest) = line.strip_prefix('"') else {
                continue;
            };
            let (from, rest) = rest.split_once('"')?;
            let Some(rest) = rest.strip_prefix(" -> \"") else {
                // A node line, `"<name>" [label = ...];`, or no graph
                // this reader knows: half a graph would answer "no users".
                if rest.starts_with(" [") {
                    continue;
                }
                return None;
            };
            let (to, _) = rest.split_once('"')?;
            let (a, b) = (g.id(from)?, g.id(to)?);
            edges.push((a, b));
        }
        for (r, by) in &edges {
            let list = g.referrers.get_mut(usize::try_from(*r).ok()?)?;
            list.push(*by);
        }
        let names: HashMap<u32, String> = g.ids.iter().map(|(n, i)| (*i, n.clone())).collect();
        let tail = |i: &u32| tail_of(&names, *i);
        let ids_named = |want: &dyn Fn(&str) -> bool| -> BTreeSet<u32> {
            tops.iter()
                .filter_map(|t| store_name_full(t))
                .filter(|n| want(store_tail(n)))
                .filter_map(|n| g.ids.get(n).copied())
                .collect()
        };
        let top_ids = ids_named(&|t| matches!(t, "system-path" | "home-manager-path"));
        let holders = ids_named(&|t| UNIT_HOLDERS.contains(&t));
        let mut direct = HashMap::new();
        for (r, by) in &edges {
            // A set is no program, also where it refers to another set.
            if top_ids.contains(by)
                && !top_ids.contains(r)
                && let Some(parsed) = parse_store_name(tail(r))
            {
                direct.insert(*r, parsed.pname);
            }
        }
        if top_ids.is_empty() || edges.iter().all(|(_, by)| !top_ids.contains(by)) {
            return None;
        }
        g.direct = direct;
        // What each path refers to directly.
        let mut refs: HashMap<u32, Vec<u32>> = HashMap::new();
        for (r, by) in &edges {
            refs.entry(*by).or_default().push(*r);
        }
        // The paths whose closure holds a top-level set.
        let mut has_set: BTreeSet<u32> = top_ids.clone();
        let mut todo: Vec<u32> = top_ids.iter().copied().collect();
        while let Some(i) = todo.pop() {
            for b in g.referrers_of(i) {
                if has_set.insert(*b) {
                    todo.push(*b);
                }
            }
        }
        // The units and the packages with units of their own.
        let mut units: Vec<(u32, String)> = Vec::new();
        let mut packaged: Vec<(u32, String)> = Vec::new();
        for (r, by) in &edges {
            if !holders.contains(by) || r == by {
                continue;
            }
            let t = tail(r);
            let home = tail(by) == "home-manager-files";
            if !home && t.starts_with("unit-") {
                if let Some(name) = t.strip_prefix("unit-").filter(|n| n.ends_with(".service")) {
                    units.push((*r, unit_name(names.get(r).map(String::as_str), name)));
                }
            } else if home {
                if t.ends_with(".service") && !t.starts_with("hm_") {
                    units.push((*r, unit_name(names.get(r).map(String::as_str), t)));
                }
            } else if let Some(parsed) = parse_store_name(t) {
                packaged.push((*r, parsed.pname));
            }
        }
        units.sort();
        units.dedup();
        packaged.sort();
        packaged.dedup();
        let unit_ids: BTreeSet<u32> = units.iter().map(|(i, _)| *i).collect();
        // A unit's candidates: its own references and its scripts'.
        let mut candidates: Vec<(u32, BTreeSet<u32>)> = Vec::new();
        for (u, _) in &units {
            let mut c: BTreeSet<u32> = BTreeSet::new();
            for r in refs.get(u).into_iter().flatten() {
                if tail(r).starts_with("unit-script-") {
                    c.extend(refs.get(r).into_iter().flatten().filter(|x| *x != r));
                } else {
                    c.insert(*r);
                }
            }
            c.remove(u);
            candidates.push((*u, c));
        }
        let mut count: HashMap<u32, usize> = HashMap::new();
        for (_, c) in &candidates {
            for r in c {
                let n = count.entry(*r).or_default();
                *n = n.saturating_add(1);
            }
        }
        let common = |r: &u32| {
            units.len() >= COMMON_FROM_UNITS
                && count.get(r).copied().unwrap_or_default().saturating_mul(2) > units.len()
        };
        // What a set refers to directly, for `VIEW_FROM_REFS`.
        let in_set: BTreeSet<u32> = edges
            .iter()
            .filter(|(_, by)| top_ids.contains(by))
            .map(|(r, _)| *r)
            .collect();
        let view = |r: &u32| {
            let own = refs.get(r).map(Vec::as_slice).unwrap_or_default();
            own.len() >= VIEW_FROM_REFS
                && own
                    .iter()
                    .filter(|x| in_set.contains(x))
                    .count()
                    .saturating_mul(2)
                    > own.len()
        };
        let mut service_ids: HashMap<String, u32> = HashMap::new();
        let mut service = |g: &mut Graph, name: &str| -> Option<u32> {
            if let Some(i) = service_ids.get(name) {
                return Some(*i);
            }
            let i = u32::try_from(g.services.len()).ok()?;
            g.services.push(name.to_string());
            service_ids.insert(name.to_string(), i);
            Some(i)
        };
        for ((u, c), (_, name)) in candidates.iter().zip(&units) {
            let s = service(&mut g, name)?;
            for r in c {
                let t = tail(r);
                if top_ids.contains(r)
                    || holders.contains(r)
                    || has_set.contains(r)
                    || unit_ids.contains(r)
                    || t.starts_with("unit-")
                    || t.starts_with("X-Restart-Triggers-")
                    || t.starts_with("X-Reload-Triggers-")
                    || common(r)
                    || view(r)
                    || r == u
                {
                    continue;
                }
                g.carries.entry(*r).or_default().push(s);
            }
        }
        for (p, name) in &packaged {
            if has_set.contains(p) || view(p) || common(p) {
                continue;
            }
            let s = service(&mut g, name)?;
            g.carries.entry(*p).or_default().push(s);
        }
        Some(g)
    }

    fn referrers_of(&self, i: u32) -> &[u32] {
        usize::try_from(i)
            .ok()
            .and_then(|i| self.referrers.get(i))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// The programs whose closure holds `path` (the path itself and every
    /// path that refers to it, step by step, that a set refers to
    /// directly), and the services with a carrier among those paths.
    fn users(&mut self, path: &str) -> Users {
        let Some(start) = store_name_full(path).and_then(|n| self.ids.get(n).copied()) else {
            return Users::default();
        };
        if !self.reached.contains_key(&start) {
            let mut seen: BTreeSet<u32> = BTreeSet::from([start]);
            let mut todo = vec![start];
            while let Some(i) = todo.pop() {
                for b in self.referrers_of(i) {
                    if seen.insert(*b) {
                        todo.push(*b);
                    }
                }
            }
            let services: BTreeSet<u32> = seen
                .iter()
                .filter_map(|i| self.carries.get(i))
                .flatten()
                .copied()
                .collect();
            seen.retain(|i| self.direct.contains_key(i));
            self.reached.insert(start, (seen, services));
        }
        let Some((programs, services)) = self.reached.get(&start) else {
            return Users::default();
        };
        Users {
            programs: programs
                .iter()
                .filter_map(|i| self.direct.get(i).cloned())
                .collect(),
            services: services
                .iter()
                .filter_map(|i| usize::try_from(*i).ok())
                .filter_map(|i| self.services.get(i).cloned())
                .collect(),
        }
    }
}

/// `<name>` of the path numbered `i`, empty when there is none.
fn tail_of(names: &HashMap<u32, String>, i: u32) -> &str {
    names.get(&i).map_or("", |n| store_tail(n))
}

/// A unit's name: the one `.service` file in its store path (NixOS makes
/// `@` and `:` a `-` in the store name: `getty@.service` is stored as
/// `unit-getty-.service`), else the name from the store.
fn unit_name(full: Option<&str>, fallback: &str) -> String {
    let read = full.and_then(|n| std::fs::read_dir(format!("/nix/store/{n}")).ok());
    let mut found: Vec<String> = read
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(".service"))
        .collect();
    match (found.pop(), found.is_empty()) {
        (Some(n), true) => n,
        _ => fallback.to_string(),
    }
}

/// `<hash>-<name>` of `/nix/store/<hash>-<name>`.
fn store_name_full(path: &str) -> Option<&str> {
    path.strip_prefix("/nix/store/")
        .filter(|n| !n.contains('/'))
}

/// `<name>` of `<hash>-<name>`.
fn store_tail(name: &str) -> &str {
    name.split_once('-').map_or(name, |(_, t)| t)
}

/// More programs than this use a version: it is a library almost everything
/// uses ("system-wide").
const USERS_LIMIT: usize = 40;

/// Which programs the user actually starts, and which services the system
/// runs, pull this package in: (programs, services), each a list of names,
/// the programs "system-wide" (and the services null) for a library almost
/// everything uses, both null when nix-store could not say.
pub fn users_of(
    paths: &BTreeSet<String>,
    tops: &BTreeMap<String, Vec<String>>,
    pname: &str,
    seen: &mut Seen,
) -> (Value, Value) {
    if SYSTEM_WIDE.contains(&pname) {
        return ("system-wide".into(), Value::Null);
    }
    if seen.users_failed {
        return (Value::Null, Value::Null);
    }
    let key: Vec<String> = tops
        .values()
        .flatten()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // No top-level set (a test inventory without one): no program to ask
    // about, which is an answer.
    if key.is_empty() {
        return (Value::Array(Vec::new()), Value::Array(Vec::new()));
    }
    if !seen.graphs.contains_key(&key) {
        let ns = nix_store();
        let mut cmd: Vec<&str> = vec![&ns, "-q", "--graph"];
        cmd.extend(key.iter().map(String::as_str));
        let graph = run(&cmd, Duration::from_secs(60), &[0])
            .ok()
            .and_then(|dot| Graph::parse(&dot, &key));
        let Some(graph) = graph else {
            seen.users_failed = true;
            return (Value::Null, Value::Null);
        };
        seen.graphs.insert(key.clone(), graph);
    }
    let Some(graph) = seen.graphs.get_mut(&key) else {
        return (Value::Null, Value::Null);
    };
    let mut found = Users::default();
    for p in paths.iter().take(6) {
        let u = graph.users(p);
        found.programs.extend(u.programs);
        found.services.extend(u.services);
    }
    found.programs.remove(pname);
    // The services never make it "system-wide": the card names the first
    // few and counts the rest, and a long list of them must not hide the
    // programs.
    if found.programs.len() > USERS_LIMIT {
        return ("system-wide".into(), Value::Null);
    }
    let list = |s: BTreeSet<String>| Value::Array(s.into_iter().map(Value::from).collect());
    (list(found.programs), list(found.services))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_come_from_one_graph() {
        let h = |c: char| c.to_string().repeat(32);
        let p = |c: char, n: &str| format!("/nix/store/{}-{n}", h(c));
        let e = |a: char, an: &str, b: char, bn: &str| {
            format!(
                "\"{}-{an}\" -> \"{}-{bn}\" [color = \"red\"];\n",
                h(a),
                h(b)
            )
        };
        let mut dot = String::from("digraph G {\n");
        dot.push_str(&format!(
            "\"{}-system-path\" [label = \"system-path\"];\n",
            h('s')
        ));
        dot.push_str(&e('a', "prog-a-1.0", 's', "system-path"));
        dot.push_str(&e('b', "prog-b-2.0", 's', "system-path"));
        dot.push_str(&e('l', "libfoo-1.2", 'm', "middle-1"));
        dot.push_str(&e('m', "middle-1", 'a', "prog-a-1.0"));
        dot.push_str(&e('l', "libfoo-1.2", 'b', "prog-b-2.0"));
        dot.push_str(&e('x', "other-1", 'b', "prog-b-2.0"));
        // A set that refers to itself is no program.
        dot.push_str(&e('s', "system-path", 's', "system-path"));
        dot.push_str("}\n");
        let tops = vec![p('s', "system-path")];
        let mut g = Graph::parse(&dot, &tops).unwrap_or_default();
        assert!(!g.direct.is_empty(), "the graph reads");
        let want: BTreeSet<String> = ["prog-a".to_string(), "prog-b".to_string()].into();
        assert_eq!(g.users(&p('l', "libfoo-1.2")).programs, want);
        assert_eq!(
            g.users(&p('x', "other-1")).programs,
            ["prog-b".to_string()].into()
        );
        // A program reaches itself; a path outside the graph reaches nothing.
        assert_eq!(
            g.users(&p('a', "prog-a-1.0")).programs,
            ["prog-a".to_string()].into()
        );
        assert_eq!(g.users(&p('z', "gone-1")), Users::default());
        // No edge to the sets asked about, or a broken edge line: no graph.
        assert!(Graph::parse(&dot, &[p('q', "system-path")]).is_none());
        assert!(Graph::parse("\"abc", &tops).is_none());
        // A quoted line of another shape: no half graph.
        let odd = dot.replacen(" -> ", " => ", 1);
        assert!(Graph::parse(&odd, &tops).is_none());
        // Whole store paths as ids (older nix) read the same.
        let full = "salmx".chars().fold(dot.clone(), |d, c| {
            d.replace(&format!("\"{}", h(c)), &format!("\"/nix/store/{}", h(c)))
        });
        let mut g2 = Graph::parse(&full, &tops).unwrap_or_default();
        assert_eq!(g2.users(&p('l', "libfoo-1.2")).programs, want);
        assert!(Graph::parse("", &tops).is_none());
    }

    #[test]
    fn services_are_what_units_run() {
        // Each name gets its own hash, so the edges read by name.
        let mut hashes: Vec<String> = Vec::new();
        let mut full = |name: &str| -> String {
            let n = hashes
                .iter()
                .position(|h| h == name)
                .unwrap_or(hashes.len());
            if n == hashes.len() {
                hashes.push(name.to_string());
            }
            format!("{n:032}-{name}")
        };
        let mut dot = String::from("digraph G {\n");
        let mut edge = |from: &str, to: &str| {
            let (a, b) = (full(from), full(to));
            dot.push_str(&format!("\"{a}\" -> \"{b}\" [color = \"red\"];\n"));
        };
        edge("prog-a-1.0", "system-path");
        // Ten plain units, each with its own daemon and the paths every unit
        // has: coreutils is no carrier, so its library names none of them.
        for i in 0..10 {
            let unit = format!("unit-d{i}.service");
            edge(&unit, "system-units");
            edge(&format!("daemon{i}-1.0"), &unit);
            edge("coreutils-9.11", &unit);
        }
        edge("libacl-2.3", "coreutils-9.11");
        // A package that ships units and that every unit refers to (systemd)
        // is no service either.
        edge("coreutils-9.11", "system-units");
        // The service that runs the web app, through its script too.
        edge("unit-webapp.service", "system-units");
        edge("unit-script-webapp-start", "unit-webapp.service");
        edge("webapp-2.0", "unit-script-webapp-start");
        edge("libfoo-1.2", "pyenv-3.13");
        edge("pyenv-3.13", "webapp-2.0");
        // A restart trigger is no carrier.
        edge("X-Restart-Triggers-d3", "unit-d3.service");
        edge("libtrig-1.0", "X-Restart-Triggers-d3");
        // home-manager's activation holds every program it installs: no
        // carrier.
        edge("unit-home-manager-me.service", "system-units");
        edge("home-manager-generation", "unit-home-manager-me.service");
        edge("home-manager-path", "home-manager-generation");
        edge("prog-h-1.0", "home-manager-path");
        edge("libh-1.0", "prog-h-1.0");
        // A home-manager unit, a home-manager file that is no unit, and a
        // package whose own units the system links.
        edge("syncer.service", "home-manager-files");
        edge("syncer-0.5", "syncer.service");
        edge("libsync-1.0", "syncer-0.5");
        edge("hm_dbus1services.service", "home-manager-files");
        edge("libsync-1.0", "hm_dbus1services.service");
        edge("upower-1.91", "user-units");
        edge("libsync-1.0", "upower-1.91");
        // The man pages of what is installed, which a service indexes.
        edge("unit-mandb.service", "system-units");
        edge("man-paths", "unit-mandb.service");
        for i in 0..20 {
            edge(&format!("tool{i}-1.0"), "system-path");
            edge(&format!("tool{i}-1.0"), "man-paths");
        }
        edge("libtool-1.0", "tool3-1.0");
        dot.push_str("}\n");
        let tops: Vec<String> = [
            "system-path",
            "home-manager-path",
            "system-units",
            "user-units",
            "home-manager-files",
        ]
        .iter()
        .map(|n| format!("/nix/store/{}", full(n)))
        .collect();
        let mut g = Graph::parse(&dot, &tops).unwrap_or_default();
        let mut ask = |n: &str| {
            let u = g.users(&format!("/nix/store/{}", full(n)));
            (
                u.programs.into_iter().collect::<Vec<_>>(),
                u.services.into_iter().collect::<Vec<_>>(),
            )
        };
        let none: Vec<String> = Vec::new();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(ask("libfoo-1.2"), (none.clone(), s(&["webapp.service"])));
        assert_eq!(ask("libacl-2.3"), (none.clone(), none.clone()));
        assert_eq!(ask("daemon4-1.0"), (none.clone(), s(&["d4.service"])));
        assert_eq!(ask("libtrig-1.0"), (none.clone(), none.clone()));
        assert_eq!(ask("libh-1.0"), (s(&["prog-h"]), none.clone()));
        assert_eq!(ask("libtool-1.0"), (s(&["tool3"]), none.clone()));
        assert_eq!(
            ask("libsync-1.0"),
            (none.clone(), s(&["syncer.service", "upower"]))
        );
    }

    #[test]
    fn generation_names() {
        assert_eq!(generation_name("system-12-link"), Some((12, false)));
        assert_eq!(generation_name("system-7-link.txt\n"), Some((7, true)));
        assert_eq!(generation_name("system--link"), None);
        assert_eq!(generation_name("system-1-link.txt.bak"), None);
        assert_eq!(generation_name("system-1-link\n\n"), None);
    }

    #[test]
    fn versions() {
        assert_eq!(leading_version("6.18.59"), Some("6.18.59".into()));
        assert_eq!(leading_version("6.18.59-rt"), Some("6.18.59".into()));
        assert_eq!(leading_version("6.18"), Some("6.18".into()));
        assert_eq!(leading_version("6.18.59.1"), Some("6.18.59".into()));
        assert_eq!(leading_version("6"), None);
        assert_eq!(leading_version("6."), None);
        // a release candidate stays one
        assert_eq!(leading_version("6.19-rc3"), Some("6.19-rc3".into()));
        assert_eq!(leading_version("6.19.0-rc3"), Some("6.19.0-rc3".into()));
        assert_eq!(leading_version("6.19-rc"), Some("6.19".into()));
        assert_eq!(leading_version("6.19-rt3"), Some("6.19".into()));
        assert_eq!(kernel_release("6.19.0-rc3"), Some("6.19-rc3".into()));
        assert_eq!(kernel_release("6.19.0"), Some("6.19".into()));
        assert_eq!(kernel_release("6.19.0-1-default"), Some("6.19".into()));
        assert_eq!(kernel_release("6.18.59"), Some("6.18.59".into()));
        assert_eq!(kernel_release("6.0"), Some("6.0".into()));
        assert_eq!(kernel_release("6.10.0"), Some("6.10".into()));
        assert_eq!(
            linux_version("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-linux-6.19-rc3/bzImage"),
            Some("6.19-rc3".into())
        );
        assert_eq!(
            linux_version(
                "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-linux-6.19.0-xanmod1/bzImage"
            ),
            Some("6.19".into())
        );
        assert_eq!(
            linux_version("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-linux-6.18.59/bzImage"),
            Some("6.18.59".into())
        );
        assert_eq!(linux_version("/nix/store/short-linux-6.18"), None);
    }

    #[test]
    fn roots() {
        let mut f = Installed::default();
        let p = |n: &str| format!("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-{n}");
        add_root(
            &mut f,
            "current",
            &[
                p("openssl-3.5.10-bin"),
                p("openssl-3.5.10-man"),
                p("docker-runc-1.2"),
                p("system-path"),
            ],
        );
        assert_eq!(f.inv.get("openssl").map(BTreeMap::len), Some(1));
        assert!(f.inv.contains_key("runc") && f.inv.contains_key("docker-runc"));
        assert_eq!(f.tops.get("current").map(Vec::len), Some(1));
    }
}
