//! `seqnix settings`: a page that writes the settings for you.
//!
//! The settings live in Nix (`services.seqnix` of the home-manager or the
//! NixOS module), and the tool only reads the file built from them, so the
//! page cannot save anything: it starts from the settings in effect, checks
//! every value as it is typed, and gives a Nix snippet (or the JSON of
//! `~/.config/seqnix/config.json` for an install without the module) to
//! copy. A page that wrote the file itself would need a local server, and
//! would drift from the Nix code at the next rebuild.
//!
//! The page is built like the report (`report::page_html`): one HTML file,
//! 0600 in the state directory, every value through the JSON block and
//! `textContent`, the CSP by hash with Trusted Types, no request.
//!
//! One source of rules: the page's checks are run against [`SAMPLES_JSON`], whole
//! settings files with the answer this tool gives (the unit test below reads
//! each with [`read_config`]) and the field the page must name. The page runs
//! them when it is opened as `settings.html#selftest`, and `just
//! settings-shot` fails unless it logs that every one passed. A sample marked
//! `page:` is accepted by this tool, and the page is stricter: some of them
//! the Nix options refuse too (a url without a provider, a key file in the
//! store), the others would pass and fail later or make no sense (a key
//! file `~/`, lock inputs without a lock file, a hint over two lines).

use crate::SourceError;
use crate::channels::{expand_home, lock_date, lock_node, read_lock};
use crate::config::{
    CLASSIFIERS, DEFAULT_HINT_KERNEL, DEFAULT_HINT_UPDATE, config_path, is_lock_channel,
    read_config, read_limited,
};
use crate::display::View;
use crate::json::{self, Map, Value};
use crate::report::{
    REPORT_CSS, ReportError, SETTINGS_PAGE, open_in_browser, page_html, write_page,
};
use crate::state::load_json;
use crate::text::clean;
use std::path::Path;

pub const SETTINGS_JS: &str = include_str!("settings.js");
pub const SETTINGS_CSS: &str = include_str!("settings.css");

/// The patterns of single values, as JavaScript regular expressions,
/// anchored. Each is the pattern named in `config.rs` next to the check it
/// mirrors (`is_label`, `is_channel`, `is_input`, `is_model`, `url_ok`); the
/// rest of `url_ok` (no `..`, no `//` after the scheme, the port range) is
/// in settings.js and covered by the samples.
pub const PATTERNS: [(&str, &str); 8] = [
    // config::is_lock_channel, tied to it by LOCK_CHANNEL_CASES.
    ("lock_channel", r"^(?:nixos|nixpkgs)-[a-z0-9.-]{2,30}$"),
    ("label", r"^[a-z][a-z0-9-]{0,20}$"),
    ("channel", r"^[a-z0-9.-]{3,40}$"),
    ("input", r"^[A-Za-z0-9_.-]{1,60}$"),
    ("model", r"^[A-Za-z0-9_.-]{1,60}$"),
    (
        "url_microsoft",
        r"^https://[a-z0-9.-]{3,120}/[A-Za-z0-9._/-]{1,200}$",
    ),
    (
        "url_cloudflare",
        r"^https://api\.cloudflare\.com/client/v4/accounts/[0-9a-f]{32}/ai/run/@cf/[A-Za-z0-9._/-]{1,80}$",
    ),
    (
        "url_local",
        r"^http://(?:127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})/[A-Za-z0-9._/-]{0,100}$",
    ),
];

/// Whole settings files and what must happen to each (`settings_samples.json`,
/// read by this tool, the page and the Nix check `settings-rules` of
/// flake.nix): `ok` (accepted by all three), `refused:<field>` (this tool
/// refuses it, the page names that field), `page:<field>` (this tool
/// accepts it, the page and the Nix options are stricter and refuse it).
/// Every sample that is not `ok` is refused by the Nix options too.
pub const SAMPLES_JSON: &str = include_str!("settings_samples.json");

/// The samples as (settings, expectation); a sample that cannot be read is
/// left out, and the unit test fails on it.
pub fn samples() -> Vec<(Value, String)> {
    let Ok(Value::Array(list)) = json::parse(SAMPLES_JSON.as_bytes()) else {
        return Vec::new();
    };
    list.into_iter()
        .filter_map(|x| {
            let settings = x.get("settings")?.clone();
            let expect = x.get("expect")?.as_str()?.to_string();
            Some((settings, expect))
        })
        .collect()
}

fn s(v: impl Into<String>) -> Value {
    Value::String(v.into())
}

/// What the page shows of a settings file.
struct Raw {
    /// The known entries as they are written, for the fields.
    settings: Map,
    /// Entries the tool does not understand (unknown, or of the wrong
    /// type): left out of the result, and the page says so.
    dropped: Vec<String>,
}

/// The entries of a settings file as they are written, read even when the
/// tool refuses the file, so the page does not lose what can be kept.
fn raw_settings(bytes: &[u8]) -> Raw {
    let mut raw = Raw {
        settings: Map::new(),
        dropped: Vec::new(),
    };
    let Ok(Value::Object(user)) = json::parse(bytes) else {
        return raw;
    };
    let name = |k: &str| clean(k, 40);
    for (k, x) in user.iter() {
        match (k, x) {
            ("channels" | "lock_inputs" | "hints", Value::Object(o)) => {
                let mut m = Map::new();
                for (key, val) in o.iter() {
                    match val.as_str() {
                        Some(t) => m.insert(key.to_string(), s(t)),
                        None => raw.dropped.push(format!("{k}.{}", name(key))),
                    }
                }
                raw.settings.insert(k.to_string(), Value::Object(m));
            }
            ("lock_file", Value::String(t)) => {
                raw.settings.insert(k.to_string(), s(t.as_str()));
            }
            // Each entry as written when it is an object of texts, the page
            // judges them.
            ("ignore", Value::Null) => {}
            ("ignore", Value::Array(items)) => {
                let mut kept = Vec::new();
                for (n, item) in items.iter().enumerate() {
                    let entry = item.as_object().filter(|m| {
                        m.iter().all(|(ik, iv)| {
                            matches!(ik, "key" | "level" | "reason") && iv.as_str().is_some()
                        })
                    });
                    match entry {
                        Some(m) => kept.push(Value::Object(m.clone())),
                        None => raw.dropped.push(format!("ignore.{}", n.saturating_add(1))),
                    }
                }
                raw.settings.insert(k.to_string(), Value::Array(kept));
            }
            // Kept as written, the page judges the words.
            ("report_levels", Value::Array(_)) => {
                raw.settings.insert(k.to_string(), x.clone());
            }
            ("cve_records" | "nvd" | "strict_privacy", Value::Bool(b)) => {
                raw.settings.insert(k.to_string(), Value::Bool(*b));
            }
            // Kept as written, the page judges the number (1 to 365); null is
            // no wait, nothing to keep and nothing dropped.
            // Kept as written, the page judges the number (0.1 to 50 per cent).
            ("epss_threshold_percent", Value::Number(_)) => {
                raw.settings.insert(k.to_string(), x.clone());
            }
            ("update_delay_days", Value::Null) => {}
            ("update_delay_days" | "tracker_reconcile_days", Value::Number(_)) => {
                raw.settings.insert(k.to_string(), x.clone());
            }
            ("classifier", Value::Object(c)) => {
                let mut cl = Map::new();
                for (ck, cx) in c.iter() {
                    match (ck, cx) {
                        ("provider" | "url" | "model" | "key_file", Value::String(t)) => {
                            cl.insert(ck.to_string(), s(t.as_str()));
                        }
                        // Kept as written, the page judges the number.
                        ("threshold" | "max_per_run", Value::Number(_)) => {
                            cl.insert(ck.to_string(), cx.clone());
                        }
                        _ => raw.dropped.push(format!("classifier.{}", name(ck))),
                    }
                }
                raw.settings.insert(k.to_string(), Value::Object(cl));
            }
            _ => raw.dropped.push(name(k)),
        }
    }
    raw
}

/// What can be said about the key file without reading it.
fn key_file_state(path: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    if path.is_empty() {
        return String::new();
    }
    let full = match path.strip_prefix("~/") {
        Some(rest) => match std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            Some(h) => Path::new(&h).join(rest),
            None => return "cannot look: the home directory is not known".into(),
        },
        None => Path::new(path).to_path_buf(),
    };
    match std::fs::metadata(&full) {
        Err(_) => "not found, or this tool cannot see it".into(),
        Ok(m) if !m.is_file() => "this is not a file".into(),
        Ok(m) if m.mode() & 0o077 != 0 => {
            "found, but other users can read it: run chmod 600 on it".into()
        }
        Ok(_) => "found, only you can read it".into(),
    }
}

/// The most inputs of a lock file the page reads (it lists the first 40,
/// and checks the names in `lock_inputs` against all of them). Real flakes
/// have a few dozen.
const MAX_LOCK_INPUTS: usize = 1000;

/// What the page shows of the lock file in the settings: `state` (empty
/// without a lock file, `missing`, `unreadable`, `read`) and the flake's
/// own inputs, each with the branch it follows and the day it was locked,
/// so a name in `lock_inputs` can be checked against the file. The inputs
/// come from the root node, as `channels::lock_node` finds them. Only a
/// regular file is opened: a pipe at that path would hang the page.
fn lock_file_state(path: &str) -> Map {
    let mut out = Map::new();
    let state = |out: &mut Map, st: &str| {
        out.insert("state".into(), s(st));
    };
    if path.is_empty() {
        state(&mut out, "");
        return out;
    }
    if !std::fs::metadata(expand_home(path)).is_ok_and(|m| m.is_file()) {
        state(&mut out, "missing");
        return out;
    }
    let Some(lock) = read_lock(path) else {
        state(&mut out, "unreadable");
        return out;
    };
    let names: Vec<String> = lock
        .get("root")
        .and_then(Value::as_str)
        .and_then(|r| lock.get("nodes")?.get(r))
        .and_then(|n| n.get("inputs"))
        .and_then(Value::as_object)
        .map(|i| i.iter().map(|(k, _)| k.to_string()).collect())
        .unwrap_or_default();
    let mut inputs = Vec::new();
    for name in names.iter().take(MAX_LOCK_INPUTS) {
        let node = lock_node(&lock, name);
        let field = |part: &str, key: &str| {
            node.and_then(|n| n.get(part))
                .and_then(|p| p.get(key))
                .cloned()
        };
        let mut m = Map::new();
        m.insert("name".into(), s(clean(name, 60)));
        let branch = match field("original", "ref") {
            Some(Value::String(r)) => clean(&r, 60),
            _ => String::new(),
        };
        m.insert("channel".into(), Value::Bool(is_lock_channel(&branch)));
        let original = node.and_then(|n| n.get("original"));
        m.insert(
            "nixpkgs".into(),
            Value::Bool(is_lock_channel(&branch) || points_at_nixpkgs(original)),
        );
        m.insert("ref".into(), s(branch));
        let date = match field("locked", "lastModified") {
            Some(Value::Number(n)) if n.is_int() => n.as_i64().and_then(lock_date),
            _ => None,
        };
        m.insert("date".into(), s(date.unwrap_or_default()));
        inputs.push(Value::Object(m));
    }
    state(&mut out, "read");
    out.insert("inputs".into(), Value::Array(inputs));
    out.insert(
        "more".into(),
        Value::from(i64::try_from(names.len().saturating_sub(MAX_LOCK_INPUTS)).unwrap_or(0)),
    );
    out
}

/// Whether a lock input's `original` names nixpkgs: the NixOS repository on
/// a forge, the registry name, or an address of it or of the channels. Only
/// for the page's list of inputs to pick from: the other inputs are never
/// read, what they install is checked like every installed package.
fn points_at_nixpkgs(original: Option<&Value>) -> bool {
    let Some(o) = original else {
        return false;
    };
    let text = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or_default();
    match text("type") {
        "github" | "gitlab" | "sourcehut" => {
            text("owner").eq_ignore_ascii_case("nixos") && text("repo") == "nixpkgs"
        }
        "indirect" => text("id") == "nixpkgs",
        _ => {
            let url = text("url").to_ascii_lowercase();
            url.contains("github.com/nixos/nixpkgs")
                || url.contains("channels.nixos.org/")
                || url.contains("releases.nixos.org/")
                || url.contains("nixos.org/channels/")
        }
    }
}

/// The page for the settings in effect.
pub fn build_settings_page(v: &View) -> Result<String, SourceError> {
    let mut source = Map::new();
    let mut raw = Raw {
        settings: Map::new(),
        dropped: Vec::new(),
    };
    match config_path() {
        None => {
            source.insert("state".into(), s("none"));
        }
        Some(path) => {
            let shown = path.display().to_string();
            source.insert("path".into(), s(clean(&shown, 300)));
            source.insert(
                "from_nix".into(),
                Value::Bool(shown.starts_with("/nix/store/")),
            );
            if let Ok(bytes) = read_limited(&path) {
                raw = raw_settings(&bytes);
            }
            match read_config(Some(&path)) {
                Ok(_) => {
                    source.insert("state".into(), s("file"));
                }
                Err(e) => {
                    source.insert("state".into(), s("broken"));
                    source.insert("error".into(), s(clean(&e.0, 300)));
                }
            }
        }
    }
    let key_file = raw
        .settings
        .get("classifier")
        .and_then(|c| c.get("key_file"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let lock = lock_file_state(
        raw.settings
            .get("lock_file")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    // The channel the last check used, when the settings name none.
    let detected = load_json(&crate::state::checked_path("status.json"), Value::Null)
        .ok()
        .and_then(|st| {
            st.get("sources")?
                .get("channel index")?
                .get("detail")?
                .as_str()
                .map(|d| clean(d, 200))
        })
        .unwrap_or_default();
    let mut data = Map::new();
    data.insert(
        "generated_local".into(),
        s(v.local_minute(Some(&s(v.now.iso())))),
    );
    // Which configuration the result is written for: the NixOS module where
    // users read a system service's results, a module (home-manager) where
    // the settings come from the Nix store, else a settings file.
    let target = if !source.get("from_nix").is_some_and(Value::truthy) {
        "json"
    } else if crate::state::shared_dir().is_some() {
        "nixos"
    } else {
        "hm"
    };
    data.insert("target".into(), s(target));
    data.insert("source".into(), Value::Object(source));
    data.insert("settings".into(), Value::Object(raw.settings));
    data.insert(
        "dropped".into(),
        Value::Array(raw.dropped.into_iter().map(s).collect()),
    );
    data.insert("key_file_state".into(), s(key_file_state(&key_file)));
    data.insert("lock".into(), Value::Object(lock));
    data.insert("detected".into(), s(detected));
    rules_data(&mut data);
    Ok(page_html(
        "seqnix settings",
        &[REPORT_CSS, SETTINGS_CSS],
        &Value::Object(data),
        SETTINGS_JS,
    ))
}

/// The page of the project's website (`seqnix settings --web`): it works
/// before seqnix is installed (the lock file is read in the browser) and
/// holds nothing of the computer that built it: no settings file, no lock,
/// no state, no time. The same bytes for every build of one version.
pub fn build_web_settings_page() -> String {
    let mut data = Map::new();
    data.insert("web".into(), Value::Bool(true));
    data.insert("version".into(), s(env!("CARGO_PKG_VERSION")));
    data.insert("target".into(), s("hm"));
    let mut source = Map::new();
    source.insert("state".into(), s("web"));
    data.insert("source".into(), Value::Object(source));
    data.insert("settings".into(), Value::Object(Map::new()));
    data.insert("dropped".into(), Value::Array(Vec::new()));
    data.insert("key_file_state".into(), s(""));
    let mut lock = Map::new();
    lock.insert("state".into(), s(""));
    data.insert("lock".into(), Value::Object(lock));
    data.insert("detected".into(), s(""));
    rules_data(&mut data);
    page_html(
        "seqnix settings",
        &[REPORT_CSS, SETTINGS_CSS],
        &Value::Object(data),
        SETTINGS_JS,
    )
}

/// Refs that are channel branches and refs that are not: the page reads
/// them with the pattern `lock_channel`, this tool with `is_lock_channel`,
/// and both are checked against this list (the unit test, the page's
/// self-test).
const LOCK_CHANNEL_CASES: [(&str, bool); 12] = [
    ("nixos-26.05", true),
    ("nixos-unstable", true),
    ("nixpkgs-unstable", true),
    ("nixos-26.05-small", true),
    ("nixpkgs-26.05-darwin", true),
    ("nixos-a", false),
    ("nixos-", false),
    ("NixOS-26.05", false),
    ("nixos-26.05_x", false),
    ("release-26.05", false),
    ("main", false),
    ("nixos-0123456789012345678901234567890", false),
];

/// What both pages carry: the rules, the samples and the defaults, nothing
/// of this computer.
fn rules_data(data: &mut Map) {
    let mut providers = Vec::new();
    for c in CLASSIFIERS {
        let mut m = Map::new();
        m.insert("name".into(), s(c.name));
        m.insert("own_url".into(), Value::Bool(c.url.is_none()));
        m.insert("key".into(), Value::Bool(c.key_needed));
        m.insert(
            "key_optional".into(),
            Value::Bool(c.header.is_some() && !c.key_needed),
        );
        m.insert("model".into(), s(c.model));
        providers.push(Value::Object(m));
    }
    let mut patterns = Map::new();
    for (name, re) in PATTERNS {
        patterns.insert(name.into(), s(re));
    }
    let samples = samples()
        .into_iter()
        .map(|(settings, expect)| {
            let mut m = Map::new();
            m.insert("settings".into(), settings);
            m.insert("expect".into(), s(expect));
            Value::Object(m)
        })
        .collect();
    let mut defaults = Map::new();
    defaults.insert("update".into(), s(DEFAULT_HINT_UPDATE));
    defaults.insert("kernel".into(), s(DEFAULT_HINT_KERNEL));
    defaults.insert("interval".into(), s("3h"));
    data.insert("providers".into(), Value::Array(providers));
    data.insert("patterns".into(), Value::Object(patterns));
    data.insert("samples".into(), Value::Array(samples));
    data.insert("defaults".into(), Value::Object(defaults));
    let cases = LOCK_CHANNEL_CASES
        .iter()
        .map(|(r, ok)| Value::Array(vec![s(*r), Value::Bool(*ok)]))
        .collect();
    data.insert("lock_channel_cases".into(), Value::Array(cases));
}

/// `settings`: build the page, print its path, open it when asked.
pub fn settings(v: &mut View, open: bool) -> Result<i32, ReportError> {
    let html = build_settings_page(v).map_err(ReportError::State)?;
    let path = write_page(SETTINGS_PAGE, &html).map_err(ReportError::Write)?;
    v.say(&path.display().to_string());
    if open {
        open_in_browser(v, &path);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page's pattern for a channel branch says what `is_lock_channel`
    /// says: the cases go to both (the page's self-test runs them through
    /// the pattern).
    #[test]
    fn lock_channel_cases_hold() {
        for (r, want) in LOCK_CHANNEL_CASES {
            assert_eq!(is_lock_channel(r), want, "{r}");
        }
        assert!(PATTERNS.iter().any(|(n, _)| *n == "lock_channel"));
    }

    /// The website's copy of the page (docs/index.html, published with each
    /// release) is the page this build makes: a change of the page without
    /// `just web-page` fails here, so a release never ships an old one.
    #[test]
    fn website_page_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/index.html");
        let kept = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            kept == build_web_settings_page(),
            "docs/index.html is not the page this build makes: run just web-page"
        );
    }

    /// Which lock inputs the page offers: nixpkgs by any of its usual
    /// addresses, nothing else (a project of one's own, home-manager).
    #[test]
    fn nixpkgs_inputs_are_told_apart() {
        let yes = [
            r#"{"type": "github", "owner": "NixOS", "repo": "nixpkgs"}"#,
            r#"{"type": "indirect", "id": "nixpkgs"}"#,
            r#"{"type": "tarball", "url": "https://channels.nixos.org/nixos-26.05/nixexprs.tar.xz"}"#,
            r#"{"type": "git", "url": "https://github.com/NixOS/nixpkgs"}"#,
        ];
        let no = [
            r#"{"type": "github", "owner": "nix-community", "repo": "home-manager"}"#,
            r#"{"type": "git", "url": "file:///home/x/projects/tool"}"#,
            r#"{"type": "github", "owner": "someone", "repo": "nixpkgs"}"#,
            r#"{"type": "indirect", "id": "home-manager"}"#,
            "{}",
        ];
        for (text, want) in yes
            .iter()
            .map(|t| (t, true))
            .chain(no.iter().map(|t| (t, false)))
        {
            let v = json::parse(text.as_bytes()).unwrap_or(Value::Null);
            assert_eq!(points_at_nixpkgs(Some(&v)), want, "{text}");
        }
        assert!(!points_at_nixpkgs(None));
    }

    /// Every sample gets the answer it claims from this tool's own reader.
    #[test]
    fn samples_match_the_reader() {
        let dir = std::env::temp_dir().join(format!("seqnix-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_default();
        let list = samples();
        assert!(
            matches!(json::parse(SAMPLES_JSON.as_bytes()), Ok(Value::Array(a)) if a.len() == list.len()),
            "every sample has settings and an expectation"
        );
        assert!(list.len() >= 30, "a handful of samples proves little");
        for (i, (settings, expect)) in list.iter().enumerate() {
            assert!(
                settings.as_object().is_some(),
                "sample {i} is not a JSON object"
            );
            let text = json::dump(settings, json::COMPACT);
            let path = dir.join(format!("{i}.json"));
            std::fs::write(&path, &text).unwrap_or_default();
            let got = read_config(Some(&path));
            let refused = expect.strip_prefix("refused:");
            assert!(
                got.is_err() == refused.is_some(),
                "sample {i} ({text}): this tool says {got:?}, the sample says {expect}"
            );
            // Refused for the reason the sample names, not another one.
            if let (Some(field), Err(e)) = (refused, &got) {
                assert!(
                    e.0.split_once(".json: ")
                        .is_some_and(|(_, why)| why.starts_with(field)),
                    "sample {i} ({text}): refused for another reason: {}",
                    e.0
                );
            }
            assert!(
                *expect == "ok" || expect.contains(':'),
                "sample {i}: unknown expectation {expect}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
