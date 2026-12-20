//! The settings: a JSON file the home-manager or NixOS module writes and
//! points `SEQNIX_CONFIG` at. With no file at all the tool still works, on
//! the channel the running system was built from.
//!
//! Whatever is not understood is an error that names the entry, never a
//! fallback: a typo that is quietly dropped would make the tool check
//! another channel than the one the owner asked for, and report that as a
//! full check. The checks, their order and their messages came from the
//! first version of the tool. A file that is not JSON is described by line
//! and column, and a file over [`MAX_BYTES`] is refused.

use crate::SourceError;
use crate::json::{self, Map, Number, Value};
use crate::text::clean;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Larger than any settings file a person writes.
pub const MAX_BYTES: u64 = 1 << 20;

/// A provider of the optional wording classifier.
#[derive(Clone, Copy, Debug)]
pub struct ClassifierSpec {
    pub name: &'static str,
    /// None: the address is the owner's own and comes from the settings.
    pub url: Option<&'static str>,
    /// The header that carries the key.
    pub header: Option<&'static str>,
    /// Whether a key is needed; false with a header: a key is optional.
    pub key_needed: bool,
    pub prefix: &'static str,
    /// The field of the request that holds the text.
    pub text: &'static str,
    /// The default model; empty: the owner names a deployment.
    pub model: &'static str,
}

/// In the order the settings page and the error about an unknown provider
/// list them.
pub const CLASSIFIERS: [ClassifierSpec; 5] = [
    ClassifierSpec {
        name: "jev",
        url: Some("https://api.typesafe.ai/v1/systemone"),
        header: Some("Authorization"),
        key_needed: true,
        prefix: "Bearer ",
        text: "state",
        model: "jev-latest",
    },
    ClassifierSpec {
        name: "gemini",
        url: Some("https://generativelanguage.googleapis.com/v1beta/decisions"),
        header: Some("x-goog-api-key"),
        key_needed: true,
        prefix: "",
        text: "input",
        model: "gemini-decision-1",
    },
    // <resource endpoint>/providers/microsoft/v1/systemone, model = the
    // deployment name.
    ClassifierSpec {
        name: "microsoft",
        url: None,
        header: Some("api-key"),
        key_needed: true,
        prefix: "",
        text: "state",
        model: "",
    },
    // https://api.cloudflare.com/client/v4/accounts/<account>/ai/run/@cf/cloudflare/clef-flash
    ClassifierSpec {
        name: "cloudflare",
        url: None,
        header: Some("Authorization"),
        key_needed: true,
        prefix: "Bearer ",
        text: "state",
        model: "clef-flash",
    },
    // A server on this machine that answers /v1/systemone (open weights
    // such as Clef). A key is optional: a local server may ask for one (on a
    // machine with several users every one of them reaches loopback).
    ClassifierSpec {
        name: "local",
        url: None,
        header: Some("Authorization"),
        key_needed: false,
        prefix: "Bearer ",
        text: "state",
        model: "clef-flash",
    },
];

pub fn classifier_spec(name: &str) -> Option<&'static ClassifierSpec> {
    CLASSIFIERS.iter().find(|c| c.name == name)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Classifier {
    /// Empty: off.
    pub provider: String,
    pub model: String,
    pub url: String,
    pub key_file: String,
    /// The lowest answer that counts as "yes", 0.9 by default: on the set
    /// measured for `wording::WORDING_NO_BELOW` every real compromised
    /// release but the borderline one scored 0.96 or more, every ordinary
    /// text 0.26 or less.
    pub threshold: f64,
    /// Texts asked about in one check. The step also stops after
    /// `classifier::WORDING_SECONDS` (90 s): at 0.4 s an answer, about 220.
    pub max_per_run: i64,
}

/// What to tell the user to do. These name commands, so they are the
/// machine owner's to set.
#[derive(Clone, Debug, PartialEq)]
pub struct Hints {
    pub update: String,
    pub kernel: String,
    pub urgent: String,
}

pub const DEFAULT_HINT_UPDATE: &str = "update the system to the latest channel release and rebuild";
pub const DEFAULT_HINT_KERNEL: &str = "update the kernel to a fixed version and reboot";
const HINT_NAMES: [&str; 3] = ["update", "kernel", "urgent"];

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// label -> channel name, in the order of the file. Empty: detected
    /// from the running system.
    pub channels: Vec<(String, String)>,
    /// Optional flake.lock to show how old each pin is.
    pub lock_file: String,
    /// label -> input name of that lock file.
    pub lock_inputs: Vec<(String, String)>,
    pub hints: Hints,
    pub classifier: Classifier,
    /// Ask the CVE Program for the records whose versions the tracker does
    /// not give (records.rs). On unless switched off.
    pub cve_records: bool,
    /// Days between full walks of the tracker window.
    pub tracker_reconcile_days: i64,
    /// The NVD: the name-match scan and its version ranges (namematch.rs,
    /// matching::nvd_raise). On unless switched off: without it exploited
    /// vulnerabilities the tracker never tied to a package are missed.
    pub nvd: bool,
    /// Show what the newest release at least this many days old holds
    /// (the owner's update wait); None: off. Only shown, it decides
    /// nothing (index.rs `sync_delayed`).
    pub update_delay_days: Option<u16>,
    /// The EPSS score from which an affected version is high (and notifies):
    /// `matching::EPSS_THRESHOLD` unless the settings choose another, from
    /// 0.001 to 0.5 (`EPSS_THRESHOLDS`). A share of one, as EPSS publishes
    /// it: the settings give it in per cent (`epss_threshold_percent`).
    pub epss_threshold: f64,
    /// Strict privacy: the update wait and the pins stop telling the release
    /// server what is found or pinned here, at a cost. The release of
    /// the update wait moves on every day (an index download almost every
    /// day), and the pins are looked at only in releases this check holds
    /// for the channels and the update wait anyway (`pins::sync_pins`).
    /// Off unless switched on.
    pub strict_privacy: bool,
    /// The level ids the HTML report shows when it opens; the reader turns
    /// the others on with the level buttons. Only how the page opens: no
    /// finding, notification or export depends on it.
    pub report_levels: Vec<&'static str>,
    /// Findings the machine's owner accepted, for every user: finding key,
    /// the level id it was accepted at, the reason. Each holds until the
    /// finding's level rises, as a user's own ignore does.
    pub ignore: Vec<MachineIgnore>,
}

/// One entry of `ignore`.
#[derive(Clone, Debug, PartialEq)]
pub struct MachineIgnore {
    pub key: String,
    pub level: &'static str,
    pub reason: String,
}

/// A finding key as the tool makes them (`T:NIXPKGS-2026-0001:foo`,
/// `V:CVE-2026-0005:bar`, `K:CVE-...`, `L:CVE-...`, `I:foo:1.0`): a known
/// prefix, then printable ASCII without spaces.
pub fn is_finding_key(s: &str) -> bool {
    ["T:", "V:", "K:", "L:", "I:"]
        .iter()
        .any(|p| s.starts_with(p))
        && (3..=200).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The bounds of `update_delay_days`.
pub const DELAY_DAYS: std::ops::RangeInclusive<i64> = 1..=365;

/// What `epss_threshold` may be: below 0.001 every scored vulnerability
/// would notify, above 0.5 almost none (FIRST: 50% leaves out 98.8%).
pub const EPSS_THRESHOLDS: std::ops::RangeInclusive<f64> = 0.001..=0.5;

/// The same bounds as the settings write them (`epss_threshold_percent`):
/// in per cent, as people read EPSS, while EPSS publishes a share of one.
/// The name says the unit, so a "0.1" copied from a text about EPSS shares
/// is not taken for 10%.
pub const EPSS_PERCENT: std::ops::RangeInclusive<f64> = 0.1..=50.0;

/// The levels the report shows when the settings do not choose.
pub const REPORT_LEVELS: [&str; 3] = ["critical", "high", "watch"];

const REPORT_LEVELS_TEXT: &str =
    "report_levels: a list of one or more of critical, high, medium and low";

impl Default for Config {
    fn default() -> Self {
        Config {
            channels: Vec::new(),
            lock_file: String::new(),
            lock_inputs: Vec::new(),
            hints: Hints {
                update: DEFAULT_HINT_UPDATE.to_string(),
                kernel: DEFAULT_HINT_KERNEL.to_string(),
                urgent: String::new(),
            },
            classifier: Classifier {
                provider: String::new(),
                model: String::new(),
                url: String::new(),
                key_file: String::new(),
                threshold: 0.9,
                max_per_run: 200,
            },
            cve_records: true,
            tracker_reconcile_days: crate::tracker::RECONCILE_DAYS,
            nvd: true,
            update_delay_days: None,
            epss_threshold: crate::matching::EPSS_THRESHOLD,
            strict_privacy: false,
            report_levels: REPORT_LEVELS.to_vec(),
            ignore: Vec::new(),
        }
    }
}

impl Config {
    /// The hint `key` ("update", "kernel", "urgent") as shown to the user.
    pub fn hint(&self, key: &str) -> String {
        let (set, default) = match key {
            "update" => (&self.hints.update, DEFAULT_HINT_UPDATE),
            "kernel" => (&self.hints.kernel, DEFAULT_HINT_KERNEL),
            _ => (&self.hints.urgent, ""),
        };
        clean(if set.is_empty() { default } else { set }, 300)
    }
}

// ---------------------------------------------------------------- patterns

/// Every byte is in `ok` and the length is from `min` to `max`: the
/// `[class]{min,max}` patterns of the settings, always matched whole.
fn all_of(s: &str, min: usize, max: usize, ok: impl Fn(u8) -> bool) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(ok)
}

fn lower_digit(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// `[a-z0-9.\-]{3,40}`
pub fn is_channel(s: &str) -> bool {
    all_of(s, 3, 40, |b| lower_digit(b) || b == b'.' || b == b'-')
}

/// `[a-z][a-z0-9\-]{0,20}`
pub fn is_label(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase())
        && all_of(s, 1, 21, |b| lower_digit(b) || b == b'-')
}

/// `[A-Za-z0-9_.\-]{1,60}`
pub fn is_input(s: &str) -> bool {
    all_of(s, 1, 60, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
    })
}

/// `(nixos|nixpkgs)-[a-z0-9.\-]{2,30}`: a ref in flake.lock is any branch
/// name, only these are channels with a package index.
pub fn is_lock_channel(s: &str) -> bool {
    ["nixos-", "nixpkgs-"].iter().any(|p| {
        s.strip_prefix(p)
            .is_some_and(|rest| all_of(rest, 2, 30, |b| lower_digit(b) || b == b'.' || b == b'-'))
    })
}

/// `[A-Za-z0-9._\-]{1,60}`
fn is_model(s: &str) -> bool {
    is_input(s)
}

fn path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-')
}

/// The address patterns of the providers whose address is the owner's own.
fn url_ok(provider: &str, url: &str) -> bool {
    let shape = match provider {
        // https://[a-z0-9.\-]{3,120}/[A-Za-z0-9._/\-]{1,200}
        "microsoft" => url
            .strip_prefix("https://")
            .and_then(|r| r.split_once('/'))
            .is_some_and(|(host, path)| {
                all_of(host, 3, 120, |b| lower_digit(b) || b == b'.' || b == b'-')
                    && all_of(path, 1, 200, path_byte)
            }),
        // https://api\.cloudflare\.com/client/v4/accounts/[0-9a-f]{32}/ai/run/@cf/[A-Za-z0-9._/\-]{1,80}
        "cloudflare" => url
            .strip_prefix("https://api.cloudflare.com/client/v4/accounts/")
            .and_then(|r| r.split_once("/ai/run/@cf/"))
            .is_some_and(|(account, model)| {
                all_of(account, 32, 32, |b| {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }) && all_of(model, 1, 80, path_byte)
            }),
        // http://(127\.0\.0\.1|localhost|\[::1\]):[0-9]{1,5}/[A-Za-z0-9._/\-]{0,100}
        "local" => url
            .strip_prefix("http://")
            .and_then(|r| {
                ["127.0.0.1:", "localhost:", "[::1]:"]
                    .iter()
                    .find_map(|h| r.strip_prefix(h))
            })
            .and_then(|r| r.split_once('/'))
            .is_some_and(|(port, path)| {
                all_of(port, 1, 5, |b| b.is_ascii_digit())
                    && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
                    && all_of(path, 0, 100, path_byte)
            }),
        _ => false,
    };
    shape
        && !url.contains("..")
        && url
            .split_once("://")
            .is_some_and(|(_, rest)| !rest.contains("//"))
}

// ---------------------------------------------------------------- reading

/// `SEQNIX_CONFIG`, else the first of `~/.config/seqnix/config.json` and
/// `/etc/seqnix/config.json` that exists, else none.
pub fn config_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("SEQNIX_CONFIG").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".config/seqnix/config.json"));
    home.into_iter()
        .chain([PathBuf::from("/etc/seqnix/config.json")])
        .find(|p| p.exists())
}

static CONFIG: OnceLock<Result<Config, SourceError>> = OnceLock::new();

/// The settings, read once per process.
pub fn load_config() -> Result<&'static Config, SourceError> {
    CONFIG
        .get_or_init(|| read_config(config_path().as_deref()))
        .as_ref()
        .map_err(Clone::clone)
}

/// One line for commands that only display: they go on with the defaults,
/// but say so.
pub fn config_problem() -> Option<String> {
    load_config().err().map(|e| {
        format!("{e}. Checks are incomplete and the built-in advice is shown until it is fixed.")
    })
}

/// The text of an OS error without Rust's " (os error N)", which is
/// Python's `strerror`.
fn strerror(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(at) if e.raw_os_error().is_some() => s.get(..at).unwrap_or(&s).to_string(),
        _ => s,
    }
}

pub(crate) fn read_limited(path: &Path) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(path).map_err(|e| strerror(&e))?;
    let mut buf = Vec::new();
    f.take(MAX_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| strerror(&e))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_BYTES {
        return Err("the file is larger than 1 MB".to_string());
    }
    Ok(buf)
}

/// Line and column (from 1, in characters) of a byte offset.
fn line_col(input: &[u8], offset: usize) -> (usize, usize) {
    let before = input.get(..offset).unwrap_or(input);
    let line = before
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        .saturating_add(1);
    let start = before
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i.saturating_add(1));
    let col = String::from_utf8_lossy(before.get(start..).unwrap_or_default())
        .chars()
        .count()
        .saturating_add(1);
    (line, col)
}

/// The settings in `path`, or the defaults when there is no file.
pub fn read_config(path: Option<&Path>) -> Result<Config, SourceError> {
    let mut cfg = Config::default();
    let Some(path) = path else {
        return Ok(cfg);
    };
    // The file name only: this text ends up in the status and in exports.
    let raw = path.as_os_str().to_string_lossy();
    let base = raw.rsplit('/').next().unwrap_or_default();
    let place = format!("settings file {}", clean(base, 60));
    let bytes = read_limited(path)
        .map_err(|why| SourceError(format!("cannot read the {place}: {}", clean(&why, 120))))?;
    let user = json::parse(&bytes).map_err(|e| {
        let (line, col) = line_col(&bytes, e.offset);
        let why = format!("{} at line {line}, column {col}", e.kind_text());
        SourceError(format!("cannot read the {place}: {}", clean(&why, 120)))
    })?;
    let Some(user) = user.as_object() else {
        return Err(SourceError(format!("{place}: expected an object")));
    };
    let bad = |what: String| Err(SourceError(format!("{place}: {what}")));

    for (key, _) in user.iter() {
        if !matches!(
            key,
            "channels"
                | "lock_file"
                | "lock_inputs"
                | "hints"
                | "classifier"
                | "cve_records"
                | "tracker_reconcile_days"
                | "nvd"
                | "epss_threshold_percent"
                | "update_delay_days"
                | "strict_privacy"
                | "report_levels"
                | "ignore"
        ) {
            if key == "epss_threshold" {
                return bad(
                    "epss_threshold is now epss_threshold_percent, in per cent: 0.1 there is 10 here"
                        .into(),
                );
            }
            return bad(format!("unknown entry {}", clean(key, 40)));
        }
    }

    let empty = Map::new();
    let cl = match user.get("classifier") {
        None => &empty,
        Some(Value::Object(m)) => m,
        Some(_) => return bad("classifier must be an object".into()),
    };
    for (k, v) in cl.iter() {
        let name = format!("classifier.{}", clean(k, 40));
        let c = &mut cfg.classifier;
        match k {
            "threshold" => match v.as_f64() {
                Some(x) if (0.5..=0.99).contains(&x) => c.threshold = x,
                _ => return bad(format!("{name}: a number from 0.5 to 0.99")),
            },
            "max_per_run" => match v
                .as_number()
                .filter(|n| n.is_int())
                .and_then(Number::as_i64)
            {
                Some(n) if (1..=2000).contains(&n) => c.max_per_run = n,
                _ => return bad(format!("{name}: a whole number from 1 to 2000")),
            },
            "provider" | "model" | "url" | "key_file" => {
                let Some(s) = v.as_str() else {
                    return bad(format!("{name}: the value must be text"));
                };
                if k == "provider" && !s.is_empty() && classifier_spec(s).is_none() {
                    let known: Vec<&str> = CLASSIFIERS.iter().map(|c| c.name).collect();
                    return bad(format!("{name}: the known ones are {}", known.join(", ")));
                }
                if k == "key_file" && !s.is_empty() && !(s.starts_with('/') || s.starts_with("~/"))
                {
                    return bad(format!("{name}: a full path, or one that starts with ~/"));
                }
                if k == "model" && !s.is_empty() && !is_model(s) {
                    return bad(format!("{name}: not a model name"));
                }
                let slot = match k {
                    "provider" => &mut c.provider,
                    "model" => &mut c.model,
                    "url" => &mut c.url,
                    _ => &mut c.key_file,
                };
                *slot = s.to_string();
            }
            _ => return bad(format!("{name}: unknown entry")),
        }
    }
    let c = &cfg.classifier;
    if let Some(spec) = classifier_spec(&c.provider) {
        let p = spec.name;
        if spec.url.is_none() && !url_ok(p, &c.url) {
            return bad(format!(
                "classifier.url: the address of the {p} endpoint is needed, without a query"
            ));
        }
        if spec.url.is_some() && !c.url.is_empty() {
            return bad(format!("classifier.url: {p} has a fixed address"));
        }
        if spec.key_needed && c.key_file.is_empty() {
            return bad(
                "classifier.key_file: the path of the file that holds the key is needed".into(),
            );
        }
        if c.model.is_empty() && spec.model.is_empty() {
            return bad(format!(
                "classifier.model: {p} needs the name of your deployment"
            ));
        }
    }

    for key in ["channels", "lock_inputs", "hints"] {
        let val = match user.get(key) {
            None => &empty,
            Some(Value::Object(m)) => m,
            Some(_) => return bad(format!("{key} must be an object")),
        };
        for (k, v) in val.iter() {
            let name = format!("{key}.{}", clean(k, 40));
            let Some(v) = v.as_str() else {
                return bad(format!("{name}: the value must be text"));
            };
            if key == "hints" {
                match k {
                    "update" => cfg.hints.update = v.to_string(),
                    "kernel" => cfg.hints.kernel = v.to_string(),
                    "urgent" => cfg.hints.urgent = v.to_string(),
                    _ => {
                        return bad(format!(
                            "{name}: unknown hint, the known ones are {}",
                            HINT_NAMES.join(", ")
                        ));
                    }
                }
                continue;
            }
            // The channel indexes are kept under their labels next to "schema" (index.rs).
            if k == "schema" {
                return bad(format!(
                    "{name}: the label schema is taken by seqnix itself, choose another one"
                ));
            }
            if !is_label(k) {
                return bad(format!(
                    "{name}: a label is lowercase letters, digits and dashes, and starts with a letter"
                ));
            }
            let list = if key == "channels" {
                if !is_channel(v) {
                    return bad(format!("{name}: {} is not a channel name", clean(v, 40)));
                }
                &mut cfg.channels
            } else {
                if !is_input(v) {
                    return bad(format!(
                        "{name}: {} is not a flake input name",
                        clean(v, 40)
                    ));
                }
                &mut cfg.lock_inputs
            };
            list.push((k.to_string(), v.to_string()));
        }
    }
    match user.get("cve_records") {
        None => {}
        Some(Value::Bool(b)) => cfg.cve_records = *b,
        Some(_) => return bad("cve_records: true or false".into()),
    }
    match user.get("nvd") {
        None => {}
        Some(Value::Bool(b)) => cfg.nvd = *b,
        Some(_) => return bad("nvd: true or false".into()),
    }
    match user.get("strict_privacy") {
        None => {}
        Some(Value::Bool(b)) => cfg.strict_privacy = *b,
        Some(_) => return bad("strict_privacy: true or false".into()),
    }
    match user.get("report_levels") {
        None => {}
        Some(Value::Array(items)) if !items.is_empty() => {
            let mut ids = Vec::new();
            for item in items {
                let Some(id) = item.as_str().and_then(crate::findings::level_id) else {
                    return bad(REPORT_LEVELS_TEXT.into());
                };
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            cfg.report_levels = ids;
        }
        Some(_) => return bad(REPORT_LEVELS_TEXT.into()),
    }
    match user.get("epss_threshold_percent") {
        None | Some(Value::Null) => {}
        Some(Value::Number(n)) if n.as_f64().is_some_and(|x| EPSS_PERCENT.contains(&x)) => {
            cfg.epss_threshold = n
                .as_f64()
                .map_or(crate::matching::EPSS_THRESHOLD, |p| p / 100.0);
        }
        Some(_) => {
            return bad("epss_threshold_percent: a percentage from 0.1 to 50".into());
        }
    }
    if let Some(v) = user.get("tracker_reconcile_days") {
        let Some(days @ 1..=365) = v.as_i64() else {
            return bad("tracker_reconcile_days: a whole number of days from 1 to 365".into());
        };
        cfg.tracker_reconcile_days = days;
    }
    match user.get("update_delay_days") {
        None | Some(Value::Null) => {}
        Some(Value::Number(n))
            if n.is_int() && n.as_i64().is_some_and(|d| DELAY_DAYS.contains(&d)) =>
        {
            cfg.update_delay_days = n.as_i64().and_then(|d| u16::try_from(d).ok());
        }
        Some(_) => return bad("update_delay_days: a whole number of days from 1 to 365".into()),
    }
    match user.get("lock_file") {
        None => {}
        Some(Value::String(s)) => cfg.lock_file = s.clone(),
        Some(_) => return bad("lock_file must be text".into()),
    }
    match user.get("ignore") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (n, item) in items.iter().enumerate() {
                let what = "ignore: each entry is {key, level, reason}: the key of a finding (seqnix show prints it), the level it was accepted at (critical, high, medium or low) and why, in at most 200 bytes";
                let Some(m) = item.as_object() else {
                    return bad(format!("ignore entry {}: {what}", n.saturating_add(1)));
                };
                if m.iter()
                    .any(|(k, _)| !matches!(k, "key" | "level" | "reason"))
                {
                    return bad(format!("ignore entry {}: {what}", n.saturating_add(1)));
                }
                let key = m
                    .get("key")
                    .and_then(Value::as_str)
                    .filter(|k| is_finding_key(k));
                let level = m
                    .get("level")
                    .and_then(Value::as_str)
                    .and_then(crate::findings::level_id);
                let reason = m
                    .get("reason")
                    .and_then(Value::as_str)
                    .filter(|r| !r.trim().is_empty() && r.len() <= 200);
                let (Some(key), Some(level), Some(reason)) = (key, level, reason) else {
                    return bad(format!("ignore entry {}: {what}", n.saturating_add(1)));
                };
                if cfg.ignore.iter().any(|i| i.key == key) {
                    return bad(format!(
                        "ignore entry {}: the finding {key} is listed twice",
                        n.saturating_add(1)
                    ));
                }
                cfg.ignore.push(MachineIgnore {
                    key: key.to_string(),
                    level,
                    reason: reason.to_string(),
                });
            }
        }
        Some(_) => return bad("ignore: a list of {key, level, reason}".into()),
    }
    Ok(cfg)
}

/// The machine's ignores as entries of an ignore file, for the findings
/// they name: a user's own entry for the same finding comes first.
pub fn add_machine_ignores(ignores: &mut Map, store: &Map, cfg: &Config) {
    if cfg.ignore.is_empty() {
        return;
    }
    let Some(fs) = store.get("findings").and_then(Value::as_object) else {
        return;
    };
    for f in fs.values() {
        let (Some(key), Some(id)) = (
            f.get("key").and_then(Value::as_str),
            f.get("id").and_then(Value::as_str),
        ) else {
            continue;
        };
        let Some(i) = cfg.ignore.iter().find(|i| i.key == key) else {
            continue;
        };
        // The user's own entry for this finding comes first, unless the
        // machine's accepts a higher level (the user's stopped holding).
        let own = ignores
            .get(id)
            .filter(|e| e.get("key").and_then(Value::as_str) == Some(key))
            .map(|e| {
                crate::matching::rank(e.get("level").and_then(Value::as_str).unwrap_or("critical"))
            });
        if own.is_some_and(|r| r >= crate::matching::rank(i.level)) {
            continue;
        }
        {
            let mut e = Map::new();
            e.insert("key".into(), key.into());
            e.insert("level".into(), i.level.into());
            e.insert("reason".into(), i.reason.as_str().into());
            e.insert("machine".into(), Value::Bool(true));
            ignores.insert(id.to_string(), Value::Object(e));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert!(is_channel("nixos-26.05"));
        assert!(!is_channel("ni"));
        assert!(!is_channel("nixos-26.05\n"));
        assert!(is_label("stable") && is_label("a") && !is_label("1a") && !is_label("Stable"));
        assert!(!is_label(&"a".repeat(22)));
        assert!(is_lock_channel("nixos-unstable") && is_lock_channel("nixpkgs-unstable"));
        assert!(!is_lock_channel("master") && !is_lock_channel("nixos-u"));
        assert!(url_ok("local", "http://127.0.0.1:8080/v1/systemone"));
        assert!(url_ok("local", "http://[::1]:1/"));
        assert!(!url_ok("local", "http://127.0.0.1:0/"));
        assert!(!url_ok("local", "http://127.0.0.1:65536/"));
        assert!(!url_ok("local", "http://localhost:80/a//b"));
        assert!(!url_ok("local", "http://localhost:80/a/../b"));
        assert!(!url_ok("local", "http://example.org:80/"));
        assert!(url_ok(
            "microsoft",
            "https://my-res.openai.azure.com/providers/microsoft/v1/systemone"
        ));
        assert!(!url_ok(
            "microsoft",
            "https://my-res.openai.azure.com/a?b=c"
        ));
        assert!(url_ok(
            "cloudflare",
            "https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/run/@cf/cloudflare/clef-flash"
        ));
    }
}
