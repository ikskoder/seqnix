//! Matching: tracker issues, kernel.org records, KEV entries about program
//! families, nixpkgs' own "insecure" marks and name-match hits, each against
//! what is installed, to candidate findings.
//!
//! A candidate is the JSON object the findings history stores, in the
//! history's key order, so `merge_findings` copies it as it is.
//!
//! The inputs are this tool's own state files. One of the wrong shape is
//! refused as damaged ("the local copy of ... is damaged"), also where a
//! value of the wrong type would never be read (a title that is a number,
//! a record that is not an object but is never looked into). The
//! candidates found through one tracker attribute that names several
//! installed packages are in the order of their names, the same from run
//! to run.

use crate::SourceError;
use crate::delayed::{Delayed, delayed_of};
use crate::findings::CLOSED_GONE;
use crate::index::Index;
use crate::inventory::Inventory;
use crate::json::{Map, Value};
use crate::kernel::{KernelVerdict, kernel_judge, ranges_from_value};
use crate::releases::Names;
use crate::store::parse_store_name;
use crate::text::is_word;
use crate::time::{Timestamp, parse_iso};
use crate::version::{Verdict, judge, vercmp};
use crate::wording::{Wording, WordingVerdict, wording_verdict};
use nvdscan::nvd::Cve;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The default of the setting `epss_threshold` (config.rs): an affected
/// version with an EPSS score at or above it is high. 0.10 is the quieter
/// of the usual choices; the settings page lists the others and who argues
/// for them (FIRST: 0.04 is the work of acting on every CVSS critical).
pub const EPSS_THRESHOLD: f64 = 0.10;
/// How long a KEV entry counts as new where no version can be judged (an
/// engine family, a kernel entry without a kernel.org record): 30 days
/// after it was added, or until its `dueDate` when that is later. CISA
/// gives agencies until `dueDate` to apply the fix (BOD 22-01), usually
/// three weeks, longer for old vulnerabilities newly listed: a machine
/// updated on that schedule still lacks the fix before it. After both, a
/// browser installed today carries the fix, and an entry from last year
/// must not fire against it.
pub const ADVISORY_LOOKBACK_DAYS: i64 = 30;
const LOOKBACK_MICROS: i64 = ADVISORY_LOOKBACK_DAYS * 86_400_000_000;

/// Whether a KEV entry still counts as new (see `ADVISORY_LOOKBACK_DAYS`).
fn kev_still_new(e: &Map, now: Timestamp) -> bool {
    let day = |k: &str| e.get(k).and_then(Value::as_str).and_then(parse_iso);
    let added = day("added").is_some_and(|a| a.0 >= now.0.saturating_sub(LOOKBACK_MICROS));
    // The whole due day counts.
    let due = day("due").is_some_and(|d| d.0.saturating_add(86_400_000_000) > now.0);
    added || due
}

/// The level ids, lowest first. People see `findings::level_word` of them:
/// low, medium, high, critical.
pub const LEVELS: [&str; 4] = ["info", "watch", "high", "critical"];

/// The place of a level in `LEVELS`, -1 for anything else.
pub fn rank(level: &str) -> i32 {
    LEVELS
        .iter()
        .position(|l| *l == level)
        .and_then(|p| i32::try_from(p).ok())
        .unwrap_or(-1)
}

/// Packages that parse untrusted input from the network or from files a
/// user opens, or that sit on a privilege boundary. A tracker issue for one
/// of these gets the level `watch` (shown as "medium") even when nobody
/// exploits it. What belongs here, by store name:
/// - every program that renders web content: the browsers and the apps
///   built on a browser engine (all members of `FAMILIES` are here, so a
///   tracker issue in librewolf weighs what one in firefox does);
/// - messengers and mail clients, which show what strangers send;
/// - decoders of images, audio, video, documents and archives, and the
///   desktop programs that open such files (GNOME and KDE alike);
/// - network daemons a NixOS machine runs as a server (web, mail, DNS, VPN,
///   file sharing, databases);
/// - the privilege boundary: the kernel, sudo, polkit, systemd, the
///   container runtimes, nix itself;
/// - libraries the above use to read that input (TLS, XML, compression).
pub const FRONTLINE: [&str; 146] = [
    "firefox",
    "firefox-unwrapped",
    "google-chrome",
    "chromium",
    "ungoogled-chromium",
    "brave",
    "electron",
    "vscode",
    "code",
    "thunderbird",
    "telegram-desktop",
    "webkitgtk",
    "epiphany",
    "qtwebengine",
    "linux",
    "openssh",
    "openssl",
    "glibc",
    "systemd",
    "curl",
    "sudo",
    "polkit",
    "dbus",
    "xwayland",
    "xorg-server",
    "gnome-shell",
    "mutter",
    "networkmanager",
    "wpa_supplicant",
    "bluez",
    "cups",
    "avahi",
    "freetype",
    "harfbuzz",
    "libpng",
    "libjpeg-turbo",
    "libwebp",
    "libtiff",
    "libheif",
    "libavif",
    "libjxl",
    "librsvg",
    "gdk-pixbuf",
    "imagemagick",
    "ffmpeg",
    "gstreamer",
    "gst-plugins-base",
    "gst-plugins-good",
    "gst-plugins-bad",
    "gst-plugins-ugly",
    "libvpx",
    "dav1d",
    "mpv",
    "vlc",
    "poppler",
    "mupdf",
    "ghostscript",
    "evince",
    "papers",
    "zlib",
    "xz",
    "bzip2",
    "zstd",
    "brotli",
    "libarchive",
    "7zip",
    "p7zip",
    "unzip",
    "unrar",
    "gnutar",
    "git",
    "bash",
    "zsh",
    "python3",
    "nodejs",
    "docker",
    "containerd",
    "runc",
    "podman",
    "flatpak",
    "bubblewrap",
    "nix",
    "gnupg",
    "sqlite",
    "libxml2",
    "expat",
    "nss",
    "gnutls",
    "libssh",
    "libssh2",
    "samba",
    "freerdp",
    "qtbase",
    "glib",
    "gtk4",
    "gtk+3",
    "pipewire",
    "wireplumber",
    "keepassxc",
    "yt-dlp",
    "virtualbox",
    "libsoup",
    "glib-networking",
    "rsync",
    "vim",
    "nautilus",
    "tinysparql",
    "localsearch",
    // By the criteria above, beyond the first list.
    "microsoft-edge",
    "vivaldi",
    "opera",
    "librewolf",
    "tor-browser",
    "mullvad-browser",
    "wpewebkit",
    "signal-desktop",
    "discord",
    "slack",
    "obsidian",
    "ferdium",
    "freetube",
    "element-desktop",
    "kwin",
    "plasma-workspace",
    "okular",
    "dolphin",
    "gwenview",
    "ark",
    "kio",
    "nginx",
    "caddy",
    "apache-httpd",
    "haproxy",
    "postfix",
    "dovecot",
    "exim",
    "bind",
    "unbound",
    "dnsmasq",
    "openvpn",
    "tailscale",
    "syncthing",
    "transmission",
    "postgresql",
    "mariadb-server",
    "redis",
];

/// Reachable from the network or from web content without the user picking
/// a hostile server first. Only these notify on "CVSS 9+, network" alone.
/// What belongs here: browsers and the engines they render with, messengers
/// that receive from strangers, daemons that listen on the network, and the
/// libraries that read what arrives (TLS, HTTP content decoding, images and
/// fonts on web pages). Every entry is also in `FRONTLINE`.
pub const EXPOSED: [&str; 72] = [
    "firefox",
    "firefox-unwrapped",
    "google-chrome",
    "chromium",
    "ungoogled-chromium",
    "brave",
    "electron",
    "vscode",
    "code",
    "thunderbird",
    "webkitgtk",
    "qtwebengine",
    "linux",
    "openssh",
    "openssl",
    "glibc",
    "systemd",
    "curl",
    "sudo",
    "polkit",
    "dbus",
    "networkmanager",
    "wpa_supplicant",
    "bluez",
    "cups",
    "avahi",
    "xz",
    "zlib",
    "libwebp",
    "libpng",
    "libjpeg-turbo",
    "freetype",
    "harfbuzz",
    "libxml2",
    "expat",
    "nss",
    "gnutls",
    "glib-networking",
    "libsoup",
    "pipewire",
    "docker",
    "containerd",
    "runc",
    "nix",
    "brotli",
    "zstd",
    // By the criteria above, beyond the first list.
    "microsoft-edge",
    "vivaldi",
    "opera",
    "librewolf",
    "tor-browser",
    "mullvad-browser",
    "wpewebkit",
    "epiphany",
    "signal-desktop",
    "discord",
    "slack",
    "telegram-desktop",
    "element-desktop",
    "samba",
    "nginx",
    "caddy",
    "apache-httpd",
    "haproxy",
    "postfix",
    "dovecot",
    "exim",
    "bind",
    "unbound",
    "dnsmasq",
    "openvpn",
    "tailscale",
];

/// KEV entries name the engine ("Google Chromium V8"), which no installed
/// package is called. A new entry in one of these families becomes a "check
/// by hand" finding listing the programs here that embed the engine.
pub struct Family {
    pub label: &'static str,
    pub matches: fn(&str) -> bool,
    pub members: &'static [&'static str],
}

fn chromium_engine(t: &str) -> bool {
    t.contains("chromium")
        || t.contains("google chrome")
        || ["v8", "skia", "angle", "mojo"]
            .iter()
            .any(|w| whole_word(t, w))
}

fn firefox_engine(t: &str) -> bool {
    t.contains("mozilla") || t.contains("firefox")
}

fn webkit_engine(t: &str) -> bool {
    t.contains("webkit")
}

pub const FAMILIES: [Family; 3] = [
    Family {
        label: "Chromium engine",
        matches: chromium_engine,
        members: &[
            "google-chrome",
            "chromium",
            "ungoogled-chromium",
            "brave",
            "electron",
            "vscode",
            "code",
            "microsoft-edge",
            "vivaldi",
            "opera",
            "qtwebengine",
            "signal-desktop",
            "discord",
            "slack",
            "obsidian",
            "ferdium",
            "freetube",
        ],
    },
    Family {
        label: "Firefox engine",
        matches: firefox_engine,
        members: &[
            "firefox",
            "firefox-unwrapped",
            "thunderbird",
            "librewolf",
            "tor-browser",
            "mullvad-browser",
        ],
    },
    Family {
        label: "WebKit engine",
        matches: webkit_engine,
        members: &["webkitgtk", "epiphany", "wpewebkit"],
    },
];

/// KEV product wording -> the store name it means. Matched as whole words
/// against the product field only, in this order.
pub const PRODUCT_ALIASES: [(&str, &str); 37] = [
    ("gnu c library", "glibc"),
    ("glibc", "glibc"),
    ("sudo", "sudo"),
    ("openssl", "openssl"),
    ("openssh", "openssh"),
    ("curl", "curl"),
    ("libcurl", "curl"),
    ("git", "git"),
    ("freetype", "freetype"),
    ("webp", "libwebp"),
    ("libwebp", "libwebp"),
    ("imagemagick", "imagemagick"),
    ("7-zip", "7zip"),
    ("ghostscript", "ghostscript"),
    ("polkit", "polkit"),
    ("bash", "bash"),
    ("xz", "xz"),
    ("rsync", "rsync"),
    ("samba", "samba"),
    ("cups", "cups"),
    ("ffmpeg", "ffmpeg"),
    ("runc", "runc"),
    ("containerd", "containerd"),
    ("virtualbox", "virtualbox"),
    ("vim", "vim"),
    ("zlib", "zlib"),
    ("libpng", "libpng"),
    ("libxml2", "libxml2"),
    ("expat", "expat"),
    ("systemd", "systemd"),
    ("bluez", "bluez"),
    ("gstreamer", "gstreamer"),
    ("poppler", "poppler"),
    ("brotli", "brotli"),
    ("libarchive", "libarchive"),
    ("freerdp", "freerdp"),
    ("vlc", "vlc"),
];

/// Store names that are also ordinary words: a name-match hit on `file` is not
/// Rejetto HTTP File Server.
pub const COMMON_WORDS: [&str; 15] = [
    "file", "code", "db", "time", "unit", "zip", "perl", "docker", "which", "less", "patch",
    "tree", "at", "bc", "ed",
];

/// Attributes that every system has: if these do not resolve to installed
/// packages, the matcher is broken and a clean result would be a lie.
pub const CANARY_ATTRS: [&str; 6] = ["openssl", "curl", "glibc", "systemd", "bash", "coreutils"];

const TRACKER: &str = "the tracker";
const KEV: &str = "KEV";
const EPSS: &str = "the EPSS scores";
const KERNEL: &str = "the kernel.org records";
const NAME_MATCH: &str = "the name-match results";
const FINDINGS: &str = "the findings history";

fn damaged(what: &str) -> SourceError {
    SourceError(format!("the local copy of {what} is damaged"))
}

/// One tracker constraint as `judge` takes it: the status and the text.
type Constraints = Vec<(String, Option<String>)>;

fn judge_with(version: &str, cons: &Constraints) -> Verdict {
    let refs: Vec<(&str, Option<&str>)> = cons
        .iter()
        .map(|(s, c)| (s.as_str(), c.as_deref()))
        .collect();
    judge(version, &refs)
}

fn verdict_word(v: Verdict) -> &'static str {
    match v {
        Verdict::Affected => "affected",
        Verdict::Unaffected => "unaffected",
        Verdict::Unknown => "unknown",
    }
}

fn verdict_rank(v: Verdict) -> u8 {
    match v {
        Verdict::Unaffected => 0,
        Verdict::Unknown => 1,
        Verdict::Affected => 2,
    }
}

/// The worse of two verdicts, the first on a tie (Python's `max`).
fn worse(a: Verdict, b: Verdict) -> Verdict {
    if verdict_rank(b) > verdict_rank(a) {
        b
    } else {
        a
    }
}

fn kernel_word(v: KernelVerdict) -> &'static str {
    match v {
        KernelVerdict::Affected => "affected",
        KernelVerdict::Unaffected => "unaffected",
        KernelVerdict::Unknown => "unknown",
    }
}

/// What one CVE of a tracker candidate is judged by: the tracker's
/// constraints, and the CVE record when one is kept (`records.rs`).
#[derive(Clone, Debug, PartialEq)]
pub struct Basis {
    pub cons: Constraints,
    pub record: Option<Map>,
    /// The tracker's product names for this CVE.
    pub products: Vec<String>,
    /// The NVD's record of this CVE, from the name-match scan's copy.
    pub nvd: Option<Cve>,
}

/// The NVD records the matching may consult, by CVE id: those of the
/// name-match scan's copy (namematch::nvd_records). Empty without a copy.
pub type NvdRecords = HashMap<String, Cve>;

/// The product names whose NVD nodes are shown for `pname` while it stays
/// unclear, folded (records::fold): the package's own names and the
/// tracker's product names for the CVE, without the common words. Only the
/// own names may raise ([`nvd_raise`] gets `records::own_names`): a tracker
/// product can be an engine the package embeds (chrome for electron), and
/// the reduced copy has no vendor, so the name is all there is.
pub fn nvd_names(pname: &str, products: &[String]) -> Vec<String> {
    let mut names = crate::records::own_names(pname);
    names.extend(
        products
            .iter()
            .map(|p| crate::records::fold(p))
            .filter(|p| !p.is_empty() && !COMMON_WORDS.contains(&p.as_str())),
    );
    names
}

/// The NVD as a judge that only raises: an answer still open ("unknown")
/// becomes "affected" when the NVD's record covers this version under one
/// of `names` (nvdscan::nvd::affects, stricter than the scan). Nothing else
/// changes: the NVD is a third party whose ranges can be late or wrong,
/// and a wrong "not affected" would hide a vulnerability. A record that
/// cannot be judged says nothing.
pub fn nvd_raise(
    v: Verdict,
    nvd: Option<&Cve>,
    names: &[String],
    version: &str,
) -> (Verdict, bool) {
    let is_product = |p: &str| names.contains(&crate::records::fold(p));
    if v == Verdict::Unknown
        && nvd.is_some_and(|c| nvdscan::nvd::affects(c, &is_product, version).unwrap_or(false))
    {
        (Verdict::Affected, true)
    } else {
        (v, false)
    }
}

/// A product name or version as names and versions are written: one word
/// of letters, digits and `._+-~:`, at most 60 characters. Anything else
/// from the feed is not shown.
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 60
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-~:".contains(c))
}

/// Every version of a node is a [`token`] (a bound after its operator).
fn spec_tokens(spec: &nvdscan::nvd::Spec) -> bool {
    match spec {
        nvdscan::nvd::Spec::Exact(v) => token(v),
        nvdscan::nvd::Spec::Ranges(bounds) => bounds
            .iter()
            .all(|b| token(b.trim_start_matches(['<', '>', '=']))),
    }
}

/// What the NVD lists for a CVE whose answer stays open, for a person to
/// compare with: the nodes of the package's names, or every node when none
/// carries them (a program that embeds an engine: chrome for brave), at
/// most six, each kept to the characters of names and versions (feed text
/// never reaches the screen as it came).
fn nvd_says(nvd: Option<&Cve>, names: &[String]) -> Option<Value> {
    let nodes = &nvd?.nodes;
    let own: Vec<&nvdscan::nvd::Node> = nodes
        .iter()
        .filter(|n| names.contains(&crate::records::fold(&n.product)))
        .collect();
    let chosen: Vec<&nvdscan::nvd::Node> = if own.is_empty() {
        nodes.iter().collect()
    } else {
        own
    };
    let lines: Vec<String> = chosen
        .into_iter()
        .filter(|n| token(&n.product) && spec_tokens(&n.spec))
        .map(nvdscan::nvd::node_text)
        .take(6)
        .collect();
    if lines.is_empty() {
        return None;
    }
    Some(strs(lines))
}

impl Basis {
    /// The verdict for one version of `pname`, and whether the record
    /// decided it. The tracker's per-branch hint is not part of it; the
    /// NVD may raise what is still open.
    pub fn judge(&self, version: &str, pname: &str) -> Result<(Verdict, bool), SourceError> {
        let t = judge_with(version, &self.cons);
        let products: Vec<&str> = self.products.iter().map(String::as_str).collect();
        let r = match &self.record {
            Some(rec) => crate::records::judge_record(rec, version, pname, &products)?,
            None => None,
        };
        let (v, by_record) = crate::records::combine(t, r);
        let names = crate::records::own_names(pname);
        Ok((
            nvd_raise(v, self.nvd.as_ref(), &names, version).0,
            by_record,
        ))
    }
}

/// One candidate finding.
#[derive(Clone, Debug, PartialEq)]
pub struct Cand {
    /// What the findings history stores.
    pub data: Map,
    /// What the CVEs that make a tracker candidate are judged by: is
    /// another version, of an earlier generation, affected too. Empty for
    /// the other sources.
    pub live: Vec<Basis>,
}

impl Cand {
    fn new(data: Map) -> Self {
        Cand {
            data,
            live: Vec::new(),
        }
    }

    /// Is `version` affected by one of the records of this candidate.
    pub fn affects(&self, version: &str) -> bool {
        let pname = self
            .data
            .get("pname")
            .and_then(Value::as_str)
            .unwrap_or_default();
        self.live.iter().any(|b| {
            b.judge(version, pname)
                .is_ok_and(|(v, _)| v == Verdict::Affected)
        })
    }
}

/// Candidates by finding key, in the order they were found: the order in
/// which new findings get their numbers. A key found again keeps its place
/// and takes the new value.
#[derive(Clone, Debug, Default)]
pub struct Cands {
    order: Vec<String>,
    by_key: HashMap<String, Cand>,
}

impl Cands {
    pub fn insert(&mut self, key: String, cand: Cand) {
        if !self.by_key.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.by_key.insert(key, cand);
    }

    pub fn get(&self, key: &str) -> Option<&Cand> {
        self.by_key.get(key)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Cand> {
        self.by_key.get_mut(key)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.by_key.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Cand)> {
        self.order
            .iter()
            .filter_map(|k| self.by_key.get(k).map(|c| (k.as_str(), c)))
    }

    /// The candidates without those whose key `drop` names.
    pub fn without(self, drop: impl Fn(&str) -> bool) -> Cands {
        let mut out = Cands::default();
        let Cands { order, mut by_key } = self;
        for k in order {
            if !drop(&k)
                && let Some(c) = by_key.remove(&k)
            {
                out.insert(k, c);
            }
        }
        out
    }

    /// Python's `dict.update`.
    pub fn extend(&mut self, other: Cands) {
        let Cands { order, mut by_key } = other;
        for k in order {
            if let Some(c) = by_key.remove(&k) {
                self.insert(k, c);
            }
        }
    }
}

fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Map {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    m
}

fn strs<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> Value {
    Value::Array(items.into_iter().map(|s| Value::from(s.as_ref())).collect())
}

/// `d[key]` of an object: missing is a damaged copy.
fn req<'a>(m: &'a Map, key: &str, what: &str) -> Result<&'a Value, SourceError> {
    m.get(key).ok_or_else(|| damaged(what))
}

fn req_str<'a>(m: &'a Map, key: &str, what: &str) -> Result<&'a str, SourceError> {
    req(m, key, what)?.as_str().ok_or_else(|| damaged(what))
}

fn as_obj<'a>(v: &'a Value, what: &str) -> Result<&'a Map, SourceError> {
    v.as_object().ok_or_else(|| damaged(what))
}

/// `x or []` where only a list is a list: false-ish is empty, anything else
/// that is not a list is a damaged copy.
fn list_or_empty<'a>(v: Option<&'a Value>, what: &str) -> Result<&'a [Value], SourceError> {
    match v {
        Some(Value::Array(a)) => Ok(a),
        Some(v) if v.truthy() => Err(damaged(what)),
        _ => Ok(&[]),
    }
}

/// `v >= x` as Python compares a number (or a bool) with a float.
fn py_ge(v: &Value, x: f64, what: &str) -> Result<bool, SourceError> {
    match v {
        Value::Number(n) => Ok(match n.as_f64() {
            Some(f) => f >= x,
            // An integer too large for a float: only its sign matters.
            None => !n.to_json().starts_with('-'),
        }),
        Value::Bool(b) => Ok(if *b { 1.0 >= x } else { 0.0 >= x }),
        _ => Err(damaged(what)),
    }
}

/// `epss and epss[0] >= threshold`.
fn epss_high(epss: &Value, threshold: f64) -> Result<bool, SourceError> {
    if !epss.truthy() {
        return Ok(false);
    }
    let first = epss
        .as_array()
        .and_then(<[Value]>::first)
        .ok_or_else(|| damaged(EPSS))?;
    py_ge(first, threshold, EPSS)
}

// ------------------------------------------------------------- the index

/// The channels of the package index whose newest release is at hand.
pub fn index_labels<'a>(index: &Index<'a>) -> Vec<&'a str> {
    index.labels()
}

fn channel<'a>(index: &Index<'a>, label: &str) -> &'a Value {
    index.entry(label).unwrap_or(&Value::Null)
}

/// The names of a label's newest release.
fn names_of<'a>(index: &Index<'a>, label: &str) -> Result<Option<&'a Names>, SourceError> {
    Ok(index.newest(label).map(|r| &r.names))
}

/// `names.get(attr)` as a store name, None when missing (the store keeps
/// no empty one).
fn name_in<'a>(names: Option<&'a Names>, attr: &str) -> Result<Option<&'a str>, SourceError> {
    Ok(names.and_then(|n| n.get(attr)).filter(|s| !s.is_empty()))
}

/// `^[a-z0-9][a-z0-9._+\-]{0,80}$`, where `$` also takes a final newline.
fn pname_re(x: &str) -> bool {
    let body = x.strip_suffix('\n').unwrap_or(x);
    let mut chars = body.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && body.len() <= 81
        && chars.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '+' | '-')
        })
}

/// `re.sub(r"_[0-9_]+$", "", s)`: from the first `_` of the trailing run
/// of digits and underscores, if at least one character follows it. `$`
/// also matches before a final newline, which stays.
fn strip_number_suffix(s: &str) -> String {
    let (body, nl) = match s.strip_suffix('\n') {
        Some(b) => (b, "\n"),
        None => (s, ""),
    };
    let tail = body
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit() || *c == '_')
        .count();
    let start = body.len().saturating_sub(tail);
    let run = body.get(start..).unwrap_or_default();
    match run.find('_') {
        Some(i) if i.saturating_add(1) < run.len() => {
            let cut = start.saturating_add(i);
            format!("{}{nl}", body.get(..cut).unwrap_or_default())
        }
        _ => s.to_string(),
    }
}

/// `^python3(\d+)Packages\.(.+)$` to `python3.<digits>-<rest lowered>`.
/// Digits of other scripts would not pass the name check that follows,
/// so only ASCII digits are taken.
fn python_attr(attr: &str) -> Option<String> {
    let rest = attr.strip_prefix("python3")?;
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let (num, rest) = (rest.get(..digits)?, rest.get(digits..)?);
    let rest = rest.strip_prefix("Packages.")?;
    let name = rest.strip_suffix('\n').unwrap_or(rest);
    if name.is_empty() || name.contains('\n') {
        return None;
    }
    Some(format!("python3.{num}-{}", py_lower(name)))
}

/// The installed `python3.N-x` names a Python package attribute stands for:
/// `python3Packages.x` with any N, `python3NNPackages.x` with that N. The
/// index names the default interpreter's copy only, and when the default
/// moves on (3.13 to 3.14) the old copy is still installed, as vulnerable as
/// before: without these its findings closed. The package's name is the
/// attribute's last part, or the name the index gives it (`django_4` is
/// `python3.13-django`).
fn python_installed(attr: &str, known: &BTreeSet<String>, inv: &Inventory) -> Vec<String> {
    let Some(rest) = attr.strip_prefix("python3") else {
        return Vec::new();
    };
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    let (Some(num), Some(rest)) = (rest.get(..digits), rest.get(digits..)) else {
        return Vec::new();
    };
    let Some(name) = rest.strip_prefix("Packages.").filter(|n| !n.is_empty()) else {
        return Vec::new();
    };
    let split = |k: &str| -> Option<(String, String)> {
        let (n, x) = k.strip_prefix("python3.")?.split_once('-')?;
        (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .then(|| (n.to_string(), x.to_string()))
    };
    let mut names: BTreeSet<String> = known
        .iter()
        .filter_map(|k| split(k))
        .map(|(_, x)| x)
        .collect();
    names.insert(py_lower(name));
    inv.keys()
        .filter(|k| {
            split(k).is_some_and(|(n, x)| (num.is_empty() || n == num) && names.contains(&x))
        })
        .cloned()
        .collect()
}

/// Tracker attribute -> the store names it may be installed under, and
/// whether the index knew it.
pub fn attr_pnames(attr: &str, index: &Index) -> Result<(BTreeSet<String>, bool), SourceError> {
    let mut out = BTreeSet::new();
    for label in index_labels(index) {
        let names = names_of(index, label)?;
        if let Some(parsed) = name_in(names, attr)?.and_then(parse_store_name) {
            out.insert(parsed.pname);
        }
    }
    if !out.is_empty() {
        return Ok((out, true));
    }
    // For attributes the index does not have (removed or renamed).
    // python_installed checks interpreter-qualified store names. Guessing
    // the bare suffix here would also match an unrelated native package.
    if let Some(p) = python_attr(attr) {
        out.insert(p);
    } else if !attr.starts_with("python3Packages.") {
        let last = py_lower(attr.rsplit('.').next().unwrap_or(attr));
        out.insert(strip_number_suffix(&last));
        out.insert(last);
    }
    out.retain(|x| pname_re(x));
    Ok((out, false))
}

/// Python's `str.lower()`. A character Python 3.13 does not know yet
/// (unassigned in its Unicode 15.1, so "Other") stays as it is: Rust's own
/// tables are newer and would lower it. One character at a time, so a
/// final sigma is σ where Python writes ς: both are word characters and
/// neither is ASCII, so no match can tell them apart.
fn py_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if crate::text::is_other(c) {
            out.push(c);
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// `re.sub(r"[^a-z0-9]", "", s)`.
fn alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        .collect()
}

/// Prefer exact products. When there are several, use a partial match
/// only if it identifies one of them unambiguously.
fn near_products<'a>(
    sug: &'a Map,
    pname: &str,
) -> Result<Vec<(&'a str, &'a [Value])>, SourceError> {
    let prods = list_or_empty(sug.get("ap"), TRACKER)?;
    let mut parsed: Vec<(&str, &[Value])> = Vec::with_capacity(prods.len());
    for p in prods {
        match p.as_array() {
            Some([Value::String(name), Value::Array(cons), ..]) => parsed.push((name, cons)),
            _ => return Err(damaged(TRACKER)),
        }
    }
    if parsed.len() > 1 {
        let key = alnum(pname);
        let own = crate::records::own_names(pname);
        let exact: Vec<_> = parsed
            .iter()
            .copied()
            .filter(|(name, _)| {
                let n = alnum(&py_lower(name));
                !n.is_empty() && (n == key || own.contains(&n))
            })
            .collect();
        if !exact.is_empty() {
            return Ok(exact);
        }
        let near: Vec<(&str, &[Value])> = parsed
            .iter()
            .filter(|(name, _)| {
                let n = alnum(&py_lower(name));
                !n.is_empty() && (key.contains(&n) || n.contains(&key))
            })
            .copied()
            .collect();
        // Ambiguous products can have incompatible release schedules.
        // Do not turn their union into a confirmed range for this package.
        parsed = if near.len() == 1 { near } else { Vec::new() };
    }
    Ok(parsed)
}

/// The constraints of the selected CVE product, empty if ambiguous.
fn constraints_for(sug: &Map, pname: &str) -> Result<Constraints, SourceError> {
    let mut out = Vec::new();
    for (_, cons) in near_products(sug, pname)? {
        for c in cons {
            match c.as_array() {
                Some([status, text]) => out.push((
                    status.as_str().unwrap_or_default().to_string(),
                    text.as_str().map(str::to_string),
                )),
                _ => return Err(damaged(TRACKER)),
            }
        }
    }
    Ok(out)
}

/// `re.search(r"/AV:([NALP])", cvss[2] or "")`, None without a score.
fn attack_vector(cvss: &Value) -> Result<Option<char>, SourceError> {
    if !cvss.truthy() {
        return Ok(None);
    }
    let vector = match cvss.as_array().and_then(|a| a.get(2)) {
        Some(Value::String(s)) => s.as_str(),
        Some(v) if !v.truthy() => "",
        _ => return Err(damaged(TRACKER)),
    };
    Ok(vector
        .match_indices("/AV:")
        .filter_map(|(i, _)| vector.get(i.saturating_add(4)..)?.chars().next())
        .find(|c| matches!(c, 'N' | 'A' | 'L' | 'P')))
}

/// What a fresh release of each channel ships for this package, and
/// whether that is affected.
/// The rows of one release's names: [attribute, version, verdict] of each
/// attribute that is `pname` there, judged by `bases`.
fn release_rows(
    names: Option<&Names>,
    attrs: &BTreeSet<String>,
    pname: &str,
    bases: &[Basis],
) -> Result<Vec<Value>, SourceError> {
    let mut rows = Vec::new();
    for attr in attrs {
        let Some(parsed) = name_in(names, attr)?.and_then(parse_store_name) else {
            continue;
        };
        if parsed.pname != pname {
            continue;
        }
        let mut verdicts = HashSet::new();
        for b in bases {
            verdicts.insert(verdict_rank(b.judge(&parsed.version, pname)?.0));
        }
        let v = if verdicts.contains(&2) {
            "affected"
        } else if verdicts.contains(&1) {
            "unknown"
        } else {
            "unaffected"
        };
        rows.push(Value::from(vec![
            attr.as_str().into(),
            parsed.version.as_str().into(),
            v.into(),
        ]));
    }
    Ok(rows)
}

/// The rows of one release's names for one finding.
type RowsOf<'a> = dyn Fn(Option<&Names>) -> Result<Vec<Value>, SourceError> + 'a;

/// What the newest release and the release N days old hold for one
/// finding (delayed.rs), per channel: `{days, newest: {release, published,
/// rows}, delayed: {release, published, rows} | {none} | {unknown}}`. None
/// while the update wait is off. Only shown: nothing decides by it, so a
/// copy of the older release that cannot be read is "unknown", never the
/// end of the matching.
fn releases_view(index: &Index, rows_of: &RowsOf) -> Result<Option<Value>, SourceError> {
    let mut out = Map::new();
    for label in index_labels(index) {
        let Some(delayed) = delayed_of(index, label) else {
            continue;
        };
        let ch = channel(index, label);
        let d = ch.get("delayed");
        let field = |k: &str| d.and_then(|d| d.get(k)).cloned().unwrap_or(Value::Null);
        let newest = obj([
            ("release", ch.get("release").cloned().unwrap_or(Value::Null)),
            ("published", field("latest_published")),
            ("rows", Value::Array(rows_of(names_of(index, label)?)?)),
        ]);
        let unknown = || Value::Object(obj([("unknown", Value::Bool(true))]));
        let older = match delayed {
            Ok(Delayed::Release {
                release,
                published,
                names,
            }) => match rows_of(Some(names)) {
                Ok(rows) => Value::Object(obj([
                    ("release", release.into()),
                    ("published", published.into()),
                    ("rows", Value::Array(rows)),
                ])),
                Err(_) => unknown(),
            },
            Ok(Delayed::NoneOldEnough) => Value::Object(obj([("none", Value::Bool(true))])),
            Err(()) => unknown(),
        };
        out.insert(
            label.to_string(),
            Value::Object(obj([
                ("days", field("days")),
                ("newest", Value::Object(newest)),
                ("delayed", older),
            ])),
        );
    }
    Ok((!out.is_empty()).then_some(Value::Object(out)))
}

/// What each pinned release holds for one finding (pins.rs): `{lock_newer,
/// labels: {label: {release, rows} | {unknown}}}`. None when no pin is
/// configured. A pin that could not be looked at is "unknown", never a
/// pin without the package, and "private" too when strict privacy left it
/// out.
fn pins_view(pins: &crate::pins::Pins, rows_of: &RowsOf) -> Result<Option<Value>, SourceError> {
    if pins.views.is_empty() {
        return Ok(None);
    }
    let mut labels = Map::new();
    for p in &pins.views {
        let unknown = || {
            let mut m = obj([("unknown", Value::Bool(true))]);
            if p.private {
                m.insert("private".into(), Value::Bool(true));
            }
            Value::Object(m)
        };
        let v = match p.release {
            Some((release, names)) => match rows_of(Some(names)) {
                Ok(rows) => Value::Object(obj([
                    ("release", release.into()),
                    ("rows", Value::Array(rows)),
                ])),
                Err(_) => unknown(),
            },
            None => unknown(),
        };
        labels.insert(p.label.clone(), v);
    }
    Ok(Some(Value::Object(obj([
        ("lock_newer", Value::Bool(pins.lock_newer)),
        ("labels", Value::Object(labels)),
    ]))))
}

/// The kernel findings' rows of the newest release and the release N days
/// old, while the update wait is on: the kernel of each installed series
/// (`linux_6_18` for 6.18.59) in that release, judged by the finding's
/// kernel record. Only shown; a finding it cannot read gets none.
pub fn kernel_releases(
    cands: &mut Cands,
    kcache: &Value,
    kvers: &BTreeMap<String, String>,
    index: &Index,
) {
    let mut attrs = BTreeSet::new();
    for v in kvers.values() {
        let mut parts = v.split('.');
        if let (Some(a), Some(b)) = (parts.next(), parts.next())
            && !a.is_empty()
            && !b.is_empty()
            && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())
        {
            attrs.insert(format!("linux_{a}_{b}"));
        }
    }
    let records = kcache.get("records");
    let keys: Vec<String> = cands.order.clone();
    for key in keys {
        let Some(cand) = cands.get_mut(&key) else {
            continue;
        };
        if cand.data.get("type").and_then(Value::as_str) != Some("kernel") {
            continue;
        }
        let cve = cand
            .data
            .get("cves")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(|c| c.get("id"))
            .and_then(Value::as_str);
        let ranges = cve
            .and_then(|c| records.and_then(|r| r.get(c)))
            .and_then(|r| r.get("ranges"))
            .and_then(|r| ranges_from_value(r).ok());
        let Some(ranges) = ranges else {
            continue;
        };
        let rows_of = |names: Option<&Names>| -> Result<Vec<Value>, SourceError> {
            let mut rows = Vec::new();
            for attr in &attrs {
                let Some(parsed) = name_in(names, attr)?.and_then(parse_store_name) else {
                    continue;
                };
                let (verdict, _) = kernel_judge(&ranges, &parsed.version);
                rows.push(Value::from(vec![
                    attr.as_str().into(),
                    parsed.version.as_str().into(),
                    kernel_word(verdict).into(),
                ]));
            }
            Ok(rows)
        };
        if let Ok(Some(view)) = releases_view(index, &rows_of) {
            cand.data.insert("releases".into(), view);
        }
    }
}

fn tip_versions(
    attrs: &BTreeSet<String>,
    pname: &str,
    index: &Index,
    bases: &[Basis],
) -> Result<Value, SourceError> {
    let mut out = Map::new();
    for label in index_labels(index) {
        let ch = channel(index, label);
        let rows = release_rows(names_of(index, label)?, attrs, pname, bases)?;
        if !rows.is_empty() {
            let release = ch.get("release").cloned().unwrap_or(Value::Null);
            out.insert(
                label.to_string(),
                Value::Object(obj([("release", release), ("rows", Value::Array(rows))])),
            );
        }
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------- tracker

/// A CVE row of a tracker candidate: id, judgement, title, the CVE
/// record's date when it decided, and the NVD's mark (raised, or what it
/// lists while open).
type TrackerRow = (String, CveRow, Value, Option<String>, Option<Value>);

/// One CVE of a tracker candidate, as judged.
struct CveRow {
    verdict: Verdict,
    confidence: &'static str,
    versions: Vec<String>,
    mal: bool,
    mal_maybe: bool,
    kev: Value,
    epss: Value,
    cvss: Value,
    /// Set when `epss` is a score kept from the open finding (EPSS could
    /// not be had): the level and type this CVE gave that finding. The
    /// kept score may hold the CVE there, never raise it beyond.
    epss_cap: Option<(&'static str, &'static str)>,
}

/// The KEV entry of a CVE, None when there is none (or an empty one).
fn kev_entry<'a>(entries: &'a Map, cve: &str) -> Result<Option<&'a Map>, SourceError> {
    match entries.get(cve) {
        Some(Value::Object(m)) if !m.is_empty() => Ok(Some(m)),
        Some(v) if v.truthy() => Err(damaged(KEV)),
        _ => Ok(None),
    }
}

fn kev_entries(kev: &Value) -> Result<&Map, SourceError> {
    kev.get("entries")
        .and_then(Value::as_object)
        .ok_or_else(|| damaged(KEV))
}

/// `{"added", "ransom", "mal"}` of a KEV entry. `mal` is KEV's own mark of
/// planted code, kept apart from the classifier's answer so that a row
/// carried over while KEV is missing keeps it (`Fallback`).
fn kev_ref(e: &Map) -> Result<Value, SourceError> {
    Ok(Value::Object(obj([
        ("added", req(e, "added", KEV)?.clone()),
        ("ransom", req(e, "ransom", KEV)?.clone()),
        ("mal", Value::Bool(e.get("mal").is_some_and(Value::truthy))),
    ])))
}

/// What a tracker candidate keeps from the open finding of the same key
/// while KEV or EPSS cannot be had (neither downloaded nor a fresh copy):
/// a missing source is "could not look", so it must neither lower a finding
/// nor take its reason away at the same level. Per CVE: the KEV entry as the
/// finding last had it (its `mal` only when stored apart, older rows say
/// nothing about it), and the EPSS score, which may only keep what that CVE
/// gave before, never raise beyond it (an old score can have fallen since).
pub struct Fallback<'a> {
    pub old: &'a Map,
    pub kev_missing: bool,
    pub epss_missing: bool,
}

impl Fallback<'_> {
    /// The stored row of `cve` in the open finding `key`.
    fn row(&self, key: &str, cve: &str) -> Option<&Map> {
        let f = self.old.get(key)?.as_object()?;
        if f.get("state").and_then(Value::as_str) != Some("open") {
            return None;
        }
        f.get("cves")?
            .as_array()?
            .iter()
            .filter_map(Value::as_object)
            .find(|r| r.get("id").and_then(Value::as_str) == Some(cve))
    }
}

fn verdict_of(word: &str) -> Option<Verdict> {
    match word {
        "affected" => Some(Verdict::Affected),
        "unaffected" => Some(Verdict::Unaffected),
        "unknown" => Some(Verdict::Unknown),
        _ => None,
    }
}

/// The level and type a stored row gave its finding, None when it cannot
/// be read.
fn stored_level(r: &Map, pname: &str, epss_threshold: f64) -> Option<(&'static str, &'static str)> {
    let row = CveRow {
        verdict: verdict_of(r.get("verdict")?.as_str()?)?,
        confidence: "",
        versions: Vec::new(),
        mal: r.get("mal").is_some_and(Value::truthy),
        mal_maybe: r.get("mal_maybe").is_some_and(Value::truthy),
        kev: r.get("kev").cloned().unwrap_or(Value::Null),
        epss: r.get("epss").cloned().unwrap_or(Value::Null),
        cvss: r.get("cvss").cloned().unwrap_or(Value::Null),
        epss_cap: None,
    };
    cve_level(&row, pname, epss_threshold).ok()
}

/// The cap a row was given while its EPSS score was a kept one.
fn stored_cap(r: &Map) -> Option<(&'static str, &'static str)> {
    const LEVELS: [&str; 4] = ["critical", "high", "watch", "info"];
    const KINDS: [&str; 8] = [
        "malicious",
        "malicious-unconfirmed",
        "exploited",
        "exploited-unconfirmed",
        "likely",
        "severe-frontline",
        "frontline",
        "other",
    ];
    let [level, kind] = r.get("epss_kept")?.as_array()? else {
        return None;
    };
    let level = LEVELS.into_iter().find(|l| Some(*l) == level.as_str())?;
    let kind = KINDS.into_iter().find(|k| Some(*k) == kind.as_str())?;
    Some((level, kind))
}

/// `cve_level` with the cap of a kept EPSS score: what the row gives
/// beyond the cap only counts when it gives it without the kept score.
fn row_level(
    c: &CveRow,
    pname: &str,
    epss_threshold: f64,
) -> Result<(&'static str, &'static str), SourceError> {
    let with = cve_level(c, pname, epss_threshold)?;
    let Some(cap) = c.epss_cap else {
        return Ok(with);
    };
    if rank(with.0) <= rank(cap.0) {
        return Ok(with);
    }
    let without = cve_level_by(c, &Value::Null, pname, epss_threshold)?;
    Ok(if rank(without.0) >= rank(cap.0) {
        without
    } else {
        cap
    })
}

/// The level and type of a tracker candidate from one of its CVEs.
fn cve_level(
    c: &CveRow,
    pname: &str,
    epss_threshold: f64,
) -> Result<(&'static str, &'static str), SourceError> {
    cve_level_by(c, &c.epss, pname, epss_threshold)
}

/// `cve_level` with the EPSS score given apart.
fn cve_level_by(
    c: &CveRow,
    epss: &Value,
    pname: &str,
    epss_threshold: f64,
) -> Result<(&'static str, &'static str), SourceError> {
    let affected = c.verdict == Verdict::Affected;
    let av = attack_vector(&c.cvss)?;
    let score = if c.cvss.truthy() {
        Some(
            c.cvss
                .as_array()
                .and_then(<[Value]>::first)
                .ok_or_else(|| damaged(TRACKER))?,
        )
    } else {
        None
    };
    let kev = c.kev.truthy();
    Ok(if c.mal {
        if affected {
            ("critical", "malicious")
        } else {
            ("high", "malicious-unconfirmed")
        }
    } else if c.mal_maybe && !kev {
        // An exploited one keeps its own name and level.
        ("high", "malicious-unconfirmed")
    } else if kev {
        if affected {
            ("critical", "exploited")
        } else {
            ("high", "exploited-unconfirmed")
        }
    } else if affected && epss_high(epss, epss_threshold)? {
        ("high", "likely")
    } else if affected
        && EXPOSED.contains(&pname)
        && av == Some('N')
        && score.map_or(Ok(false), |s| py_ge(s, 9.0, TRACKER))?
    {
        ("high", "severe-frontline")
    } else if FRONTLINE.contains(&pname) && affected {
        ("watch", "frontline")
    } else if epss_high(epss, epss_threshold)? {
        ("watch", "likely")
    } else {
        ("info", "other")
    })
}

/// The installed packages that one tracker issue maps to.
#[derive(Default)]
struct PerPname<'a> {
    attrs: BTreeSet<String>,
    sugs: BTreeMap<String, Vec<&'a Map>>,
}

/// What `match_tracker` found besides the candidates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerNotes {
    /// Attributes looked at.
    pub total_attrs: u64,
    /// Of those, the ones the index did not know.
    pub unresolved: u64,
    /// CVEs the tracker has mapped to an installed package, whatever its
    /// answer.
    pub judged: BTreeSet<String>,
    /// (CVE, package) pairs the tracker has mapped to an installed package,
    /// whatever the answer (affected, unknown, not affected by its own
    /// ranges or by the CVE record): the tracker's to judge, so no name
    /// match may report them.
    pub judged_pairs: BTreeSet<(String, String)>,
    /// Finding keys that are no candidate only because of a CVE record.
    pub closed_by_record: BTreeSet<String>,
}

/// Tracker issues against the installed packages.
#[allow(clippy::too_many_arguments)]
pub fn match_tracker(
    issues: &Map,
    inv: &Inventory,
    index: &Index,
    kev: &Value,
    epss: &Value,
    wording: &Wording,
    records: &Map,
    nvd: &NvdRecords,
    pins: &crate::pins::Pins,
    epss_threshold: f64,
    fallback: &Fallback,
) -> Result<(Cands, TrackerNotes), SourceError> {
    let mut cands = Cands::default();
    let mut notes = TrackerNotes::default();
    let mut resolved: HashMap<&str, (BTreeSet<String>, bool)> = HashMap::new();
    // Looked into only when a CVE row is made.
    let entries = kev_entries(kev);
    let scores = epss
        .get("scores")
        .and_then(Value::as_object)
        .ok_or_else(|| damaged(EPSS));
    for (code, it) in issues.iter() {
        let it = as_obj(it, TRACKER)?;
        // Not affected, not for nixpkgs: decided by the security team. "W"
        // (won't fix) is not among them: the package stays vulnerable, only
        // no fix is coming, and an exploited one must still be told.
        if matches!(it.get("status").and_then(Value::as_str), Some("NA" | "O")) {
            continue;
        }
        let mut per: Vec<(String, PerPname)> = Vec::new();
        for s in req(it, "sug", TRACKER)?
            .as_array()
            .ok_or_else(|| damaged(TRACKER))?
        {
            let s = as_obj(s, TRACKER)?;
            let pk = as_obj(req(s, "pk", TRACKER)?, TRACKER)?;
            for (attr, _) in pk.iter() {
                notes.total_attrs = notes.total_attrs.saturating_add(1);
                if !resolved.contains_key(attr) {
                    let (mut pnames, known) = attr_pnames(attr, index)?;
                    let more = python_installed(attr, &pnames, inv);
                    pnames.extend(more);
                    resolved.insert(attr, (pnames, known));
                }
                let Some((pnames, known)) = resolved.get(attr) else {
                    continue;
                };
                if !known {
                    notes.unresolved = notes.unresolved.saturating_add(1);
                }
                for pn in pnames {
                    if !inv.contains_key(pn) {
                        continue;
                    }
                    let cve = req_str(s, "cve", TRACKER)?;
                    let at = match per.iter().position(|(p, _)| p == pn) {
                        Some(i) => i,
                        None => {
                            per.push((pn.clone(), PerPname::default()));
                            per.len().saturating_sub(1)
                        }
                    };
                    if let Some((_, e)) = per.get_mut(at) {
                        e.attrs.insert(attr.to_string());
                        let suggestions = e.sugs.entry(cve.to_string()).or_default();
                        // Several attrs of one suggestion can resolve to this package.
                        if suggestions
                            .last()
                            .is_none_or(|last| !std::ptr::eq(*last, s))
                        {
                            suggestions.push(s);
                        }
                    }
                }
            }
        }
        for (pn, e) in &per {
            let Some(versions) = inv.get(pn) else {
                continue;
            };
            let mut worst_by_version: HashMap<&str, Verdict> = HashMap::new();
            let mut lowered_here = false;
            let mut rows: Vec<TrackerRow> = Vec::new();
            let mut live = Vec::new();
            // Every CVE of the issue, also those the installed versions are
            // past: a channel may still ship an affected one.
            let mut all_bases = Vec::new();
            for (cve, s) in e
                .sugs
                .iter()
                .flat_map(|(id, group)| group.iter().map(move |s| (id, *s)))
            {
                notes.judged.insert(cve.clone());
                notes.judged_pairs.insert((cve.clone(), pn.clone()));
                let cons = constraints_for(s, pn)?;
                let pk = as_obj(req(s, "pk", TRACKER)?, TRACKER)?;
                let record = match records.get(cve) {
                    None => None,
                    Some(Value::Object(m)) => Some(m.clone()),
                    Some(_) => {
                        return Err(SourceError(
                            "the local copy of the CVE records is damaged".into(),
                        ));
                    }
                };
                let products: Vec<String> = near_products(s, pn)?
                    .into_iter()
                    .map(|(name, _)| name.to_string())
                    .collect();
                let basis = Basis {
                    cons,
                    record,
                    products,
                    nvd: nvd.get(cve).cloned(),
                };
                let mut per_cve = Verdict::Unaffected;
                let mut matching_versions = Vec::new();
                let mut per_cve_tracker = Verdict::Unaffected;
                // After the CVE record, before the NVD.
                let mut per_cve_record = Verdict::Unaffected;
                let mut by_record = false;
                // Only the own names raise, the tracker's products are shown too.
                let names = crate::records::own_names(pn);
                let shown = nvd_names(pn, &basis.products);
                for ver in versions.keys() {
                    let mut v = judge_with(ver, &basis.cons);
                    if v == Verdict::Unknown {
                        // Hint only: the tracker judged this exact version itself.
                        for attr in &e.attrs {
                            let branches = match pk.get(attr) {
                                Some(Value::Object(b)) => b,
                                Some(b) if b.truthy() => return Err(damaged(TRACKER)),
                                _ => continue,
                            };
                            for bv in branches.values() {
                                let [snap, st] = bv.as_array().unwrap_or_default() else {
                                    return Err(damaged(TRACKER));
                                };
                                if snap.as_str() == Some(ver) && st.as_str() == Some("affected") {
                                    v = Verdict::Affected;
                                }
                            }
                        }
                    }
                    per_cve_tracker = worse(per_cve_tracker, v);
                    let products: Vec<&str> = basis.products.iter().map(String::as_str).collect();
                    let answer = match &basis.record {
                        Some(r) => crate::records::judge_record(r, ver, pn, &products)?,
                        None => None,
                    };
                    let (v, decided) = crate::records::combine(v, answer);
                    by_record |= decided;
                    per_cve_record = worse(per_cve_record, v);
                    let (v, _) = nvd_raise(v, basis.nvd.as_ref(), &names, ver);
                    if v != Verdict::Unaffected {
                        matching_versions.push((ver, v));
                    }
                    let prev = worst_by_version
                        .get(ver.as_str())
                        .copied()
                        .unwrap_or(Verdict::Unaffected);
                    worst_by_version.insert(ver, worse(prev, v));
                    per_cve = worse(per_cve, v);
                }
                all_bases.push(basis.clone());
                if per_cve == Verdict::Unaffected {
                    if per_cve_tracker != Verdict::Unaffected {
                        lowered_here = true;
                    }
                    continue;
                }
                let k = kev_entry(entries.as_ref().map_err(Clone::clone)?, cve)?;
                let wv = wording_verdict(s, wording)?;
                let key = format!("T:{code}:{pn}");
                let kept = if fallback.kev_missing || fallback.epss_missing {
                    fallback.row(&key, cve)
                } else {
                    None
                };
                let kev = match k {
                    Some(k) => kev_ref(k)?,
                    None if fallback.kev_missing => kept
                        .and_then(|r| r.get("kev"))
                        .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
                        .cloned()
                        .unwrap_or(Value::Null),
                    None => Value::Null,
                };
                let kev_mal = kev.get("mal").is_some_and(Value::truthy);
                let score = scores.as_ref().map_err(Clone::clone)?.get(cve).cloned();
                let kept_score = match score {
                    None if fallback.epss_missing => kept
                        .and_then(|r| r.get("epss"))
                        .filter(|v| v.truthy())
                        .cloned(),
                    _ => None,
                };
                let mut row = CveRow {
                    verdict: per_cve,
                    versions: matching_versions
                        .into_iter()
                        .filter(|(_, v)| *v == per_cve)
                        .map(|(v, _)| v.clone())
                        .collect(),
                    confidence: if per_cve_tracker == Verdict::Affected {
                        "confirmed"
                    } else if per_cve_record == Verdict::Affected {
                        "record-range"
                    } else if per_cve == Verdict::Affected {
                        "nvd-range"
                    } else {
                        "version-unknown"
                    },
                    mal: wv == WordingVerdict::Yes || kev_mal,
                    mal_maybe: wv == WordingVerdict::Unconfirmed,
                    kev,
                    epss: score.unwrap_or(Value::Null),
                    cvss: req(s, "cvss", TRACKER)?.clone(),
                    epss_cap: None,
                };
                // A kept score only keeps what this CVE gave the finding
                // before: with a version newly found affected it would
                // raise on a score that may have fallen since. A stored row
                // that cannot be read keeps nothing.
                // The cap goes on with the row (`epss_kept`) while EPSS stays
                // missing: worked out again from a row that already holds a
                // kept score, it would be what that score gave, a raise. And
                // it follows the row down: after a run that lowered the CVE
                // (its verdict back to unknown) the lower of the two holds.
                if let (Some(kept_score), Some(r)) = (kept_score, kept)
                    && let Some(cap) = match (stored_cap(r), stored_level(r, pn, epss_threshold)) {
                        (Some(a), Some(b)) => Some(if rank(b.0) < rank(a.0) { b } else { a }),
                        (a, b) => a.or(b),
                    }
                {
                    row.epss = kept_score;
                    row.epss_cap = Some(cap);
                }
                let row = row;
                let title = req(s, "title", TRACKER)?.clone();
                // Named only when the record changed this CVE's verdict.
                let decided_by = if by_record && per_cve_record != per_cve_tracker {
                    let updated = basis
                        .record
                        .as_ref()
                        .and_then(|r| r.get("updated"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    Some(updated.chars().take(10).collect())
                } else {
                    None
                };
                // Raised by the NVD, or what the NVD says while it stays open.
                let nvd_mark = if per_cve != per_cve_record {
                    Some(Value::Bool(true))
                } else if per_cve == Verdict::Unknown {
                    nvd_says(basis.nvd.as_ref(), &shown)
                } else {
                    None
                };
                // Repeated suggestions are independent evidence. Judge each
                // before combining them, so an unrelated range cannot cancel
                // a positive result or lend it a different CVSS vector.
                let mut candidate = (cve.clone(), row, title, decided_by, nvd_mark);
                if let Some(previous) = rows.last_mut().filter(|r| r.0 == *cve) {
                    let score = |r: &TrackerRow| -> Result<_, SourceError> {
                        let (level, kind) = row_level(&r.1, pn, epss_threshold)?;
                        Ok((
                            rank(level),
                            verdict_rank(r.1.verdict),
                            kind == "malicious",
                            r.1.confidence == "confirmed",
                            r.2.as_str().unwrap_or_default().to_owned(),
                        ))
                    };
                    if score(&candidate)? > score(previous)? {
                        std::mem::swap(previous, &mut candidate);
                    }
                    if previous.1.verdict == candidate.1.verdict {
                        previous.1.versions.extend(candidate.1.versions);
                        previous.1.versions.sort();
                        previous.1.versions.dedup();
                    }
                } else {
                    rows.push(candidate);
                }
                live.push(basis);
            }
            if rows.is_empty() {
                if lowered_here {
                    notes.closed_by_record.insert(format!("T:{code}:{pn}"));
                }
                continue;
            }
            let installed: Vec<Value> = versions
                .iter()
                .map(|(ver, slot)| {
                    let v = worst_by_version
                        .get(ver.as_str())
                        .copied()
                        .unwrap_or(Verdict::Unaffected);
                    Value::Object(obj([
                        ("version", ver.as_str().into()),
                        ("verdict", verdict_word(v).into()),
                        ("roots", strs(&slot.roots)),
                    ]))
                })
                .collect();
            let (mut level, mut ftype) = ("info", "other");
            let mut lead = 0;
            for (i, (_, c, _, _, _)) in rows.iter().enumerate() {
                let (lv, ty) = row_level(c, pn, epss_threshold)?;
                // At the same level "malicious" names the finding: a
                // compromised release that is also in KEV is first of all a
                // compromised release.
                if rank(lv) > rank(level)
                    || (lv == level
                        && ((ty == "malicious" && ftype != "malicious")
                            || (ty.starts_with("exploited")
                                && !ftype.starts_with("exploited")
                                && ftype != "malicious")))
                {
                    (level, ftype) = (lv, ty);
                    lead = i;
                }
            }
            // Keep the trigger, its confidence and its own versions together.
            rows.rotate_left(lead);
            let confidence = rows.first().ok_or_else(|| damaged(TRACKER))?.1.confidence;
            let cves: Vec<Value> = rows
                .into_iter()
                .map(|(id, c, title, decided_by, nvd_mark)| {
                    let mut m = obj([
                        ("id", id.into()),
                        ("verdict", verdict_word(c.verdict).into()),
                        ("versions", strs(&c.versions)),
                        ("mal", c.mal.into()),
                        ("mal_maybe", c.mal_maybe.into()),
                        ("kev", c.kev),
                        ("epss", c.epss),
                        ("cvss", c.cvss),
                        ("title", title),
                    ]);
                    if let Some((level, kind)) = c.epss_cap {
                        m.insert(
                            "epss_kept".into(),
                            Value::from(vec![level.into(), kind.into()]),
                        );
                    }
                    // The update date of the CVE record that decided the
                    // verdict of an installed version, when one did.
                    if let Some(d) = decided_by {
                        m.insert("record".into(), d.into());
                    }
                    // true: the NVD raised it. A list: what the NVD says
                    // about a CVE still open, for a person to compare with.
                    match nvd_mark {
                        Some(Value::Bool(b)) => {
                            m.insert("nvd".into(), b.into());
                        }
                        Some(says) => {
                            m.insert("nvd_says".into(), says);
                        }
                        None => {}
                    }
                    Value::Object(m)
                })
                .collect();
            let gh = as_obj(req(it, "gh", TRACKER)?, TRACKER)?;
            let data = obj([
                ("source", "tracker".into()),
                ("type", ftype.into()),
                ("level", level.into()),
                ("pname", pn.as_str().into()),
                ("title", req(it, "title", TRACKER)?.clone()),
                ("installed", Value::Array(installed)),
                ("cves", Value::Array(cves)),
                ("confidence", confidence.into()),
                ("attrs", strs(&e.attrs)),
                ("fix", tip_versions(&e.attrs, pn, index, &all_bases)?),
                (
                    "refs",
                    Value::Object(obj([
                        ("code", code.into()),
                        ("gh", req(gh, "number", TRACKER)?.clone()),
                        ("gh_state", req(gh, "state", TRACKER)?.clone()),
                        ("gh_seen", req(gh, "seen", TRACKER)?.clone()),
                        ("created", req(it, "created", TRACKER)?.clone()),
                    ])),
                ),
            ]);
            let mut data = data;
            let rows_of = |names: Option<&Names>| release_rows(names, &e.attrs, pn, &all_bases);
            if let Some(view) = releases_view(index, &rows_of)? {
                data.insert("releases".into(), view);
            }
            if let Some(view) = pins_view(pins, &rows_of)? {
                data.insert("pins".into(), view);
            }
            cands.insert(format!("T:{code}:{pn}"), Cand { data, live });
        }
    }
    Ok((cands, notes))
}

// ----------------------------------------------------------------- kernel

/// One CVE row of a KEV-based candidate: no score, no version data.
fn kev_cve(cve: &str, verdict: &str, e: &Map) -> Result<Value, SourceError> {
    let name = req(e, "name", KEV)?.clone();
    Ok(Value::Object(obj([
        ("id", cve.into()),
        ("verdict", verdict.into()),
        ("kev", kev_ref(e)?),
        ("epss", Value::Null),
        ("cvss", Value::Null),
        ("title", name),
    ])))
}

/// KEV entries about the kernel against the kernel.org records. Returns the
/// candidates and how many entries could not be judged (old entries of
/// other CNAs with no record).
pub fn match_kernel(
    kev: &Value,
    kcache: &Value,
    kvers: &BTreeMap<String, String>,
    wanted: &[String],
    old: &Map,
    now: Timestamp,
) -> Result<(Cands, u64), SourceError> {
    let mut cands = Cands::default();
    let mut legacy = 0u64;
    let kcache = as_obj(kcache, KERNEL)?;
    let records = kcache.get("records");
    let entries = if wanted.is_empty() {
        None
    } else {
        Some(kev_entries(kev)?)
    };
    for cve in wanted {
        let e = entries
            .and_then(|en| en.get(cve))
            .ok_or_else(|| damaged(KEV))
            .and_then(|e| as_obj(e, KEV))?;
        let rec = match records {
            None => None,
            Some(Value::Object(r)) => r.get(cve),
            Some(_) => return Err(damaged(KERNEL)),
        };
        let Some(rec) = rec.filter(|r| r.truthy()) else {
            continue;
        };
        let rec = as_obj(rec, KERNEL)?;
        let http = req(rec, "http", KERNEL)?;
        let is_404 = matches!(http, Value::Number(n) if n.as_f64() == Some(404.0));
        if is_404 || !req(rec, "ranges", KERNEL)?.truthy() {
            // The entry must carry its date, whether or not it is read here.
            req(e, "added", KEV)?;
            let key = format!("L:{cve}");
            let linux = req(e, "vendor", KEV)?.as_str() == Some("Linux");
            if linux && (old.contains_key(&key) || kev_still_new(e, now)) {
                let installed: Vec<Value> = kvers
                    .iter()
                    .map(|(r, v)| {
                        Value::Object(obj([
                            ("version", v.as_str().into()),
                            ("verdict", "unknown".into()),
                            ("roots", strs([r])),
                        ]))
                    })
                    .collect();
                let data = obj([
                    ("source", "kernel".into()),
                    ("type", "kernel-manual".into()),
                    ("level", "high".into()),
                    ("pname", "linux".into()),
                    ("title", req(e, "name", KEV)?.clone()),
                    ("installed", Value::Array(installed)),
                    ("cves", Value::from(vec![kev_cve(cve, "unknown", e)?])),
                    ("confidence", "manual".into()),
                    ("refs", Value::Object(Map::new())),
                    ("fix", Value::Object(Map::new())),
                ]);
                cands.insert(key, Cand::new(data));
            } else {
                legacy = legacy.saturating_add(1);
            }
            continue;
        }
        // Read only when there is a kernel to judge.
        let ranges = if kvers.is_empty() {
            Vec::new()
        } else {
            ranges_from_value(req(rec, "ranges", KERNEL)?)?
        };
        let mut by_version: Vec<(&str, KernelVerdict, Vec<&str>)> = Vec::new();
        let mut fixed: Option<String> = None;
        for (root, ver) in kvers {
            let (verdict, fx) = kernel_judge(&ranges, ver);
            if verdict == KernelVerdict::Affected
                && matches!(root.as_str(), "booted" | "current")
                && fixed.as_deref().is_none_or(str::is_empty)
            {
                fixed = fx;
            }
            match by_version.iter_mut().find(|(v, _, _)| *v == ver.as_str()) {
                Some((_, _, roots)) => roots.push(root),
                None => by_version.push((ver.as_str(), verdict, vec![root.as_str()])),
            }
        }
        let live = by_version.iter().any(|(_, verdict, roots)| {
            *verdict == KernelVerdict::Affected
                && roots.iter().any(|r| matches!(*r, "booted" | "current"))
        });
        if !live {
            continue;
        }
        let installed: Vec<Value> = by_version
            .iter()
            .map(|(v, verdict, roots)| {
                Value::Object(obj([
                    ("version", (*v).into()),
                    ("verdict", kernel_word(*verdict).into()),
                    ("roots", strs(roots)),
                ]))
            })
            .collect();
        let data = obj([
            ("source", "kernel".into()),
            ("type", "kernel".into()),
            ("level", "critical".into()),
            ("pname", "linux".into()),
            ("title", req(e, "name", KEV)?.clone()),
            ("installed", Value::Array(installed)),
            ("cves", Value::from(vec![kev_cve(cve, "affected", e)?])),
            ("confidence", "kernel-record".into()),
            ("refs", Value::Object(Map::new())),
            ("fix", Value::Object(Map::new())),
            ("kernel_fixed", fixed.map_or(Value::Null, Value::from)),
        ]);
        cands.insert(format!("L:{cve}"), Cand::new(data));
    }
    Ok((cands, legacy))
}

// --------------------------------------------------------------- families

/// `\bword\b` as Python's `re` sees word characters.
fn whole_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(i, _)| {
        let before = text.get(..i).and_then(|t| t.chars().next_back());
        let after = text
            .get(i.saturating_add(word.len())..)
            .and_then(|t| t.chars().next());
        !before.is_some_and(is_word) && !after.is_some_and(is_word)
    })
}

/// `(?<![a-z0-9])alias(?![a-z0-9])`, at any place it occurs.
fn ascii_word(text: &str, alias: &str) -> bool {
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let mut from = 0usize;
    while let Some(at) = text.get(from..).and_then(|t| t.find(alias)) {
        let i = from.saturating_add(at);
        let before = text.get(..i).and_then(|t| t.chars().next_back());
        let after = text
            .get(i.saturating_add(alias.len())..)
            .and_then(|t| t.chars().next());
        if !before.is_some_and(alnum) && !after.is_some_and(alnum) {
            return true;
        }
        // The next place a match could start.
        from = i.saturating_add(
            text.get(i..)
                .and_then(|t| t.chars().next())
                .map_or(1, char::len_utf8),
        );
    }
    false
}

/// The version of each member in a fresh release. No verdict: there is
/// nothing to judge it against.
/// The channels' versions of a KEV entry of one package (`pname`) judged
/// where that can be done: a version that is installed and affected is
/// affected in the channel too, and the NVD may raise a fresh one. A
/// version the NVD does not cover keeps its comparison with the installed
/// one ("newer than installed"): the NVD never says a version is fixed.
fn judge_tips(
    fix: &mut Value,
    pname: &str,
    affected_installed: &BTreeSet<String>,
    record: Option<&Cve>,
    names: &[String],
) {
    let Value::Object(chans) = fix else {
        return;
    };
    let labels: Vec<String> = chans.iter().map(|(k, _)| k.to_string()).collect();
    for label in labels {
        let Some(Value::Object(ch)) = chans.get_mut(&label) else {
            continue;
        };
        let Some(Value::Array(rows)) = ch.get_mut("rows") else {
            continue;
        };
        for row in rows.iter_mut() {
            let Value::Array(cells) = row else {
                continue;
            };
            let (Some(pn), Some(ver)) = (
                cells.first().and_then(Value::as_str).map(str::to_string),
                cells.get(1).and_then(Value::as_str).map(str::to_string),
            ) else {
                continue;
            };
            if pn != pname {
                continue;
            }
            let affected = affected_installed.contains(&ver)
                || nvd_raise(Verdict::Unknown, record, names, &ver).1;
            if affected && let Some(word) = cells.get_mut(2) {
                *word = "affected".into();
            }
        }
    }
}

fn family_tips(
    members: &BTreeSet<&str>,
    inv: &Inventory,
    index: &Index,
) -> Result<Value, SourceError> {
    let mut out = Map::new();
    for label in index_labels(index) {
        let ch = channel(index, label);
        let names = names_of(index, label)?;
        let mut rows = Vec::new();
        for pn in members {
            let Some(parsed) = name_in(names, pn)?.and_then(parse_store_name) else {
                continue;
            };
            let installed = inv.get(*pn);
            // An attribute that merely shares the name (`code` is not VS
            // Code) shows up as a "fresh" version older than the installed one.
            let newest = installed.is_none_or(|vs| {
                vs.keys()
                    .all(|v| vercmp(&parsed.version, v) != Ordering::Less)
            });
            if parsed.pname != *pn || !newest {
                continue;
            }
            // An older one never gets here (see above). "other" is what
            // the comparison cannot order: written differently, compared
            // equal (`1.0-1` and `1.0.1`, `01` and `1`).
            let tip = match installed {
                Some(vs) if vs.contains_key(&parsed.version) => "same",
                Some(vs)
                    if !vs.is_empty()
                        && vs
                            .keys()
                            .all(|v| vercmp(&parsed.version, v) == Ordering::Greater) =>
                {
                    "newer"
                }
                _ => "other",
            };
            rows.push(Value::from(vec![
                (*pn).into(),
                parsed.version.as_str().into(),
                tip.into(),
            ]));
        }
        if !rows.is_empty() {
            let release = ch.get("release").cloned().unwrap_or(Value::Null);
            out.insert(
                label.to_string(),
                Value::Object(obj([("release", release), ("rows", Value::Array(rows))])),
            );
        }
    }
    Ok(Value::Object(out))
}

/// A stored baseline: package -> the versions installed when the entry
/// appeared.
fn read_baseline(v: &Value) -> Result<Vec<(String, Vec<String>)>, SourceError> {
    let m = as_obj(v, FINDINGS)?;
    m.iter()
        .map(|(p, vs)| {
            let vs = vs
                .as_array()
                .ok_or_else(|| damaged(FINDINGS))?
                .iter()
                .map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| damaged(FINDINGS))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((p.to_string(), vs))
        })
        .collect()
}

/// New KEV entries about an engine or product that is installed under
/// another name.
///
/// "New" is counted from today, not from when the tool was installed: an
/// entry from last year must not fire against a browser installed this
/// morning, which already carries the fix.
///
/// One exception: a KEV product that is exactly the package's alias
/// (`openssh`, never an engine family) whose NVD range, with an upper bound
/// and of place `any`, holds an installed version today. That is no guess
/// about a family but the package itself in an exploited range, so it
/// counts whatever the entry's age, whether the tracker covers the CVE for
/// another package, and whatever version the finding started from (an
/// update within the range keeps it open). A pair the tracker judged for
/// this very package stays the tracker's. Such a finding replaces the
/// name-only lead of the same CVE and package (`V:`, check.rs).
#[allow(clippy::too_many_arguments)]
pub fn match_families(
    kev: &Value,
    inv: &Inventory,
    covered: &HashSet<String>,
    tracker_pairs: &HashSet<(String, String)>,
    old: &Map,
    index: &Index,
    nvd: &NvdRecords,
    allow_new: bool,
    now: Timestamp,
) -> Result<Cands, SourceError> {
    let mut cands = Cands::default();
    for (cve, e) in kev_entries(kev)?.iter() {
        let e = as_obj(e, KEV)?;
        // The entry must carry its date, whether or not it is read here.
        req(e, "added", KEV)?;
        let key = format!("K:{cve}");
        let prev = old.get(&key).filter(|p| p.truthy());
        let product = py_lower(req_str(e, "product", KEV)?);
        if product.contains("kernel") {
            continue;
        }
        let text = py_lower(&format!(
            "{} {} {}",
            req_str(e, "vendor", KEV)?,
            req_str(e, "product", KEV)?,
            req_str(e, "name", KEV)?
        ));
        let mut label = "";
        let mut members: BTreeSet<&str> = BTreeSet::new();
        if let Some(f) = FAMILIES.iter().find(|f| (f.matches)(&text)) {
            label = f.label;
            members = f
                .members
                .iter()
                .copied()
                .filter(|p| inv.contains_key(*p))
                .collect();
        }
        // Whether KEV's product is exactly the package's alias ("openssh"),
        // not only a word of it ("git" in Jenkins' "Git Plugin"): only then
        // may the NVD's range raise it.
        let mut exact_alias = false;
        if members.is_empty()
            && let Some((alias, pn)) = PRODUCT_ALIASES
                .iter()
                .find(|(alias, pn)| ascii_word(&product, alias) && inv.contains_key(*pn))
        {
            label = pn;
            members = BTreeSet::from([*pn]);
            exact_alias = product == *alias;
        }
        if members.is_empty() {
            continue;
        }
        // A manual hint ages out. A positive, unconditional range for
        // this exact product applies to every installed version today.
        let record = nvd.get(cve);
        let names = if exact_alias {
            if tracker_pairs.contains(&(cve.to_string(), label.to_string())) {
                continue;
            }
            crate::records::own_names(label)
        } else {
            Vec::new()
        };
        let exact_affected = exact_alias
            && inv.get(label).is_some_and(|vs| {
                vs.keys()
                    .any(|v| nvd_raise(Verdict::Unknown, record, &names, v).1)
            });
        if !exact_affected
            && (covered.contains(cve) || (prev.is_none() && (!allow_new || !kev_still_new(e, now))))
        {
            continue;
        }
        let stored = match prev.filter(|_| !exact_affected) {
            Some(Value::Object(p)) => p.get("baseline").filter(|b| b.truthy()),
            Some(_) => return Err(damaged(FINDINGS)),
            None => None,
        };
        let baseline_value = match stored {
            Some(b) => b.clone(),
            None => {
                let mut b = Map::new();
                for p in &members {
                    let vs = inv
                        .get(*p)
                        .map(|vs| strs(vs.keys()))
                        .unwrap_or(Value::Array(Vec::new()));
                    b.insert((*p).to_string(), vs);
                }
                Value::Object(b)
            }
        };
        let baseline = read_baseline(&baseline_value)?;
        // Open while any version that was installed when the entry appeared
        // is still here.
        let still: Vec<(&str, Vec<&str>)> = baseline
            .iter()
            .map(|(p, vs)| {
                let here = inv.get(p);
                let kept = vs
                    .iter()
                    .filter(|v| here.is_some_and(|h| h.contains_key(*v)))
                    .map(String::as_str)
                    .collect();
                (p.as_str(), kept)
            })
            .collect();
        if still.iter().all(|(_, vs)| vs.is_empty()) {
            continue;
        }
        let mut sorted: Vec<&(&str, Vec<&str>)> = still.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        // The NVD may raise a KEV entry matched to one package by name
        // (the package is the product, as openssh): its record's range is
        // about that package. Never a family of programs that embed an
        // engine: the NVD's product (chrome) is not the program.
        let mut raised = false;
        // The installed versions of the package the NVD showed affected.
        let mut affected_here: BTreeSet<String> = BTreeSet::new();
        let mut installed = Vec::new();
        for (p, vs) in &sorted {
            for v in vs {
                let roots = inv
                    .get(*p)
                    .and_then(|h| h.get(*v))
                    .map(|slot| strs(&slot.roots))
                    .unwrap_or(Value::Array(Vec::new()));
                let (verdict, by_nvd) = if exact_alias && *p == label {
                    nvd_raise(Verdict::Unknown, record, &names, v)
                } else {
                    (Verdict::Unknown, false)
                };
                raised |= by_nvd;
                if by_nvd {
                    affected_here.insert((*v).to_string());
                }
                installed.push(Value::Object(obj([
                    ("pname", (*p).into()),
                    ("version", (*v).into()),
                    ("verdict", verdict_word(verdict).into()),
                    ("roots", roots),
                ])));
            }
        }
        let present: BTreeSet<&str> = still
            .iter()
            .filter(|(_, vs)| !vs.is_empty())
            .map(|(p, _)| *p)
            .collect();
        // In KEV and affected by the NVD's range: exploited, as a tracker
        // finding in KEV with an affected version is.
        let (ftype, level, confidence, cve_row) = if raised {
            let mut row = kev_cve(cve, "affected", e)?;
            if let Value::Object(m) = &mut row {
                m.insert("nvd".into(), true.into());
            }
            ("exploited", "critical", "nvd-range", row)
        } else {
            let mut row = kev_cve(cve, "unknown", e)?;
            if let (Value::Object(m), Some(says)) = (&mut row, nvd_says(record, &names)) {
                m.insert("nvd_says".into(), says);
            }
            ("advisory", "high", "manual", row)
        };
        let data = obj([
            ("source", "kev-family".into()),
            ("type", ftype.into()),
            ("level", level.into()),
            ("pname", label.into()),
            ("members", strs(&present)),
            ("title", req(e, "name", KEV)?.clone()),
            ("family", label.into()),
            ("installed", Value::Array(installed)),
            ("cves", Value::from(vec![cve_row])),
            ("confidence", confidence.into()),
            ("refs", Value::Object(Map::new())),
            ("baseline", baseline_value),
            ("fix", {
                let mut fix = family_tips(&present, inv, index)?;
                if exact_alias {
                    judge_tips(&mut fix, label, &affected_here, record, &names);
                }
                fix
            }),
        ]);
        cands.insert(key, Cand::new(data));
    }
    Ok(cands)
}

// --------------------------------------------------------------- insecure

/// The attributes a label's newest release marks insecure.
fn insecure_attrs<'a>(index: &Index<'a>, label: &str) -> Vec<&'a str> {
    index
        .newest(label)
        .map(|r| r.insecure.iter().map(String::as_str).collect())
        .unwrap_or_default()
}

fn insecure_cand(pn: &str, ver: &str, inv: &Inventory) -> Cand {
    let installed: Vec<Value> = inv
        .get(pn)
        .map(|vs| {
            vs.iter()
                .map(|(v, slot)| {
                    let verdict = if v == ver { "affected" } else { "unaffected" };
                    Value::Object(obj([
                        ("version", v.as_str().into()),
                        ("verdict", verdict.into()),
                        ("roots", strs(&slot.roots)),
                    ]))
                })
                .collect()
        })
        .unwrap_or_default();
    Cand::new(obj([
        ("source", "nixpkgs-insecure".into()),
        ("type", "insecure".into()),
        ("level", "watch".into()),
        ("pname", pn.into()),
        ("title", "".into()),
        ("cves", Value::Array(Vec::new())),
        ("confidence", "nixpkgs-mark".into()),
        ("refs", Value::Object(Map::new())),
        ("fix", Value::Object(Map::new())),
        ("installed", Value::Array(installed)),
    ]))
}

/// Installed versions that nixpkgs itself marks insecure (abandoned, end of
/// life, compromised). The exact version must be installed: `openssl_1_1`
/// being marked says nothing about the current openssl that shares its
/// store name.
///
/// The index only knows the newest version of each attribute. Once the
/// channel moves on, or drops the package, it says nothing about the
/// version that is still installed here. So a finding that is already open
/// stays open until that version leaves the machine, or until the index
/// shows the very same version without the mark. A finding closed because
/// the version left (`CLOSED_GONE`) is held the same way when the version
/// comes back, a rollback say: the channel that dropped the package took
/// nothing back.
pub fn match_insecure(index: &Index, inv: &Inventory, old: &Map) -> Result<Cands, SourceError> {
    let mut cands = Cands::default();
    let labels = index_labels(index);
    for label in &labels {
        let names = names_of(index, label)?;
        for attr in insecure_attrs(index, label) {
            let name = name_in(names, attr)?;
            let Some(parsed) = name.and_then(parse_store_name) else {
                continue;
            };
            if !inv
                .get(&parsed.pname)
                .is_some_and(|vs| vs.contains_key(&parsed.version))
            {
                continue;
            }
            let key = format!("I:{}:{}", parsed.pname, parsed.version);
            if !cands.contains_key(&key) {
                cands.insert(key, insecure_cand(&parsed.pname, &parsed.version, inv));
            }
        }
    }
    let mut held: Vec<(&str, &str, &str)> = Vec::new();
    for (key, f) in old.iter() {
        let f = as_obj(f, FINDINGS)?;
        let gone = || {
            f.get("events")
                .and_then(Value::as_array)
                .and_then(|e| e.last())
                .and_then(|e| e.get("text"))
                .and_then(Value::as_str)
                == Some(CLOSED_GONE)
        };
        let held_state = match f.get("state").and_then(Value::as_str) {
            Some("open") => true,
            Some("resolved") => gone(),
            _ => false,
        };
        if f.get("source").and_then(Value::as_str) != Some("nixpkgs-insecure")
            || !held_state
            || cands.contains_key(key)
        {
            continue;
        }
        let rows = f
            .get("installed")
            .and_then(Value::as_array)
            .unwrap_or_default();
        let ver = rows
            .iter()
            .filter_map(Value::as_object)
            .find(|i| i.get("verdict").and_then(Value::as_str) == Some("affected"))
            .and_then(|i| i.get("version"));
        if let (Some(pn), Some(ver)) = (
            f.get("pname").and_then(Value::as_str),
            ver.and_then(Value::as_str),
        ) && inv.get(pn).is_some_and(|vs| vs.contains_key(ver))
        {
            held.push((key, pn, ver)); // still installed
        }
    }
    if held.is_empty() {
        return Ok(cands);
    }
    let want: HashSet<(&str, &str)> = held.iter().map(|(_, p, v)| (*p, *v)).collect();
    let prefixes: Vec<String> = want.iter().map(|(p, _)| format!("{p}-")).collect();
    let mut lifted: HashSet<(String, String)> = HashSet::new();
    for label in &labels {
        let marked: HashSet<&str> = insecure_attrs(index, label).into_iter().collect();
        let Some(names) = names_of(index, label)? else {
            continue;
        };
        for (attr, name) in names.iter() {
            if marked.contains(attr) {
                continue;
            }
            if !prefixes.iter().any(|p| name.starts_with(p.as_str())) {
                continue;
            }
            if let Some(parsed) = parse_store_name(name)
                && want.contains(&(parsed.pname.as_str(), parsed.version.as_str()))
            {
                lifted.insert((parsed.pname, parsed.version));
            }
        }
    }
    for (key, pn, ver) in held {
        if !lifted.contains(&(pn.to_string(), ver.to_string())) {
            cands.insert(key.to_string(), insecure_cand(pn, ver, inv));
        }
    }
    Ok(cands)
}

// ------------------------------------------------------------- name match

/// Name-match hits that are in KEV and whose KEV product really is this
/// package. Returns the candidates and how many hits were dropped as mere
/// name matches.
pub fn match_name_matches(
    vx: &Map,
    inv: &Inventory,
    kev: &Value,
    covered: &HashSet<(String, String)>,
) -> Result<(Cands, u64), SourceError> {
    let mut cands = Cands::default();
    let mut dropped = 0u64;
    let hits = match vx.get("hits") {
        None => &[][..],
        Some(h) => h.as_array().ok_or_else(|| damaged(NAME_MATCH))?,
    };
    let mut entries = None;
    for h in hits {
        let h = as_obj(h, NAME_MATCH)?;
        let pn = req_str(h, "pname", NAME_MATCH)?;
        let ver = req_str(h, "version", NAME_MATCH)?;
        let Some(slot) = inv.get(pn).and_then(|vs| vs.get(ver)) else {
            continue;
        };
        let cves = req(h, "cves", NAME_MATCH)?
            .as_array()
            .ok_or_else(|| damaged(NAME_MATCH))?;
        for cve in cves {
            let cve = cve.as_str().ok_or_else(|| damaged(NAME_MATCH))?;
            let en = match entries {
                Some(en) => en,
                None => {
                    let en = kev_entries(kev)?;
                    entries = Some(en);
                    en
                }
            };
            let Some(e) = kev_entry(en, cve)? else {
                continue;
            };
            if covered.contains(&(cve.to_string(), pn.to_string())) {
                continue;
            }
            let product = req_str(e, "product", KEV)?;
            let text = py_lower(&format!("{} {product}", req_str(e, "vendor", KEV)?));
            let words: HashSet<&str> = text
                .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
                .filter(|w| !w.is_empty())
                .collect();
            if pn == "linux" || COMMON_WORDS.contains(&pn) {
                // The kernel has its own rule; "file" is not Rejetto HTTP File Server.
                dropped = dropped.saturating_add(1);
                continue;
            }
            let lowered = py_lower(product);
            let alias = PRODUCT_ALIASES
                .iter()
                .find(|(a, _)| *a == lowered)
                .map(|(_, p)| *p);
            let tokens = |s: &str| {
                s.split(['-', '_', ' '])
                    .filter(|w| !w.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let same_words = pn.contains(['-', '_']) && tokens(pn) == tokens(&lowered);
            if !words.contains(pn) && alias != Some(pn) && !same_words {
                // e.g. `bolt` the Thunderbolt daemon vs Bolt CMS
                dropped = dropped.saturating_add(1);
                continue;
            }
            let key = format!("V:{cve}:{pn}");
            let fresh = obj([
                ("source", "name-match".into()),
                ("type", "name-match".into()),
                ("level", "high".into()),
                ("pname", pn.into()),
                ("title", req(e, "name", KEV)?.clone()),
                ("installed", Value::Array(Vec::new())),
                ("cves", Value::from(vec![kev_cve(cve, "unknown", e)?])),
                ("confidence", "name-match".into()),
                ("refs", Value::Object(Map::new())),
                ("fix", Value::Object(Map::new())),
            ]);
            if !cands.contains_key(&key) {
                cands.insert(key.clone(), Cand::new(fresh));
            }
            if let Some(Value::Array(rows)) = cands
                .get_mut(&key)
                .and_then(|c| c.data.get_mut("installed"))
            {
                rows.push(Value::Object(obj([
                    ("version", ver.into()),
                    ("verdict", "unknown".into()),
                    ("roots", strs(&slot.roots)),
                ])));
            }
        }
    }
    Ok((cands, dropped))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lists keep their own rules: no name twice, everything exposed is
    /// also on the front line, and every program of an engine family is on
    /// the front line (an issue in librewolf weighs what one in firefox does).
    #[test]
    fn package_lists_hold_their_rules() {
        let front: BTreeSet<&str> = FRONTLINE.iter().copied().collect();
        assert_eq!(front.len(), FRONTLINE.len(), "a name twice in FRONTLINE");
        let exposed: BTreeSet<&str> = EXPOSED.iter().copied().collect();
        assert_eq!(exposed.len(), EXPOSED.len(), "a name twice in EXPOSED");
        for e in &exposed {
            assert!(front.contains(e), "{e} is in EXPOSED, not in FRONTLINE");
        }
        for f in &FAMILIES {
            for m in f.members {
                assert!(front.contains(m), "{m} of {} is not in FRONTLINE", f.label);
            }
        }
    }

    #[test]
    fn suffixes() {
        assert_eq!(strip_number_suffix("openssl_1_1"), "openssl");
        assert_eq!(strip_number_suffix("a_b_1"), "a_b");
        assert_eq!(strip_number_suffix("a_"), "a_");
        assert_eq!(strip_number_suffix("a__"), "a");
        assert_eq!(strip_number_suffix("a_1\n"), "a\n");
        assert_eq!(strip_number_suffix("a1"), "a1");
        assert_eq!(
            python_attr("python313Packages.Django"),
            Some("python3.13-django".into())
        );
        assert_eq!(python_attr("python3Packages.x"), None);
        assert!(pname_re("openssl\n") && !pname_re("Openssl") && !pname_re(""));
    }

    #[test]
    fn words() {
        assert!(whole_word("google chromium v8", "v8"));
        assert!(!whole_word("v8x", "v8"));
        assert!(!whole_word("\u{e9}angle", "angle"));
        assert!(ascii_word("gnu c library", "gnu c library"));
        assert!(!ascii_word("libcurl", "curl"));
        assert!(ascii_word("libcurl curl", "curl"));
        assert!(ascii_word("\u{e9}curl", "curl"));
        assert_eq!(rank("high"), 2);
        assert_eq!(rank("x"), -1);
    }

    #[test]
    fn family_tip_words() {
        // Installed -> the release's version -> what the row says.
        let cases = [
            (&["1.2.0"][..], "1.2.0", Some("same")),
            (&["1.2.0"], "1.3.0", Some("newer")),
            (&["1.2.0", "1.3.0"], "1.3.0", Some("same")),
            (&["1.2.0", "1.4.0"], "1.3.0", None),
            // Written differently, compared equal: no order to tell.
            (&["1.0-1"], "1.0.1", Some("other")),
            (&["01.2"], "1.2", Some("other")),
            (&["1.2.0"], "1.1.0", None),
        ];
        for (installed, fresh, want) in cases {
            let mut inv = Inventory::new();
            let vs = inv.entry("foo".to_string()).or_default();
            for v in installed {
                vs.insert((*v).to_string(), Default::default());
            }
            let names = Names::from_pairs(vec![("foo".into(), format!("foo-{fresh}"))]);
            let mut store = crate::releases::Store::in_memory();
            let put = store.put(crate::releases::Release {
                name: "r".into(),
                insecure: Vec::new(),
                names: names.unwrap_or_default(),
            });
            assert_eq!(put, Ok(()));
            let mut ch = Map::new();
            ch.insert("release".into(), "r".into());
            let mut meta = Map::new();
            meta.insert("stable".into(), Value::Object(ch));
            let index = Index {
                meta: &meta,
                store: &store,
            };
            let members = BTreeSet::from(["foo"]);
            let got = family_tips(&members, &inv, &index).ok();
            let tip = got
                .as_ref()
                .and_then(|v| v.get("stable"))
                .and_then(|c| c.get("rows"))
                .and_then(Value::as_array)
                .and_then(|r| r.first())
                .and_then(Value::as_array)
                .and_then(|r| r.get(2))
                .and_then(Value::as_str);
            assert_eq!(tip, want, "{installed:?} -> {fresh}");
        }
    }
}
