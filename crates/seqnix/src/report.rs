//! The report: one self-contained HTML file, no server, no network, no
//! external assets.
//!
//! Every value from a feed reaches the page as JSON and is placed with
//! `textContent`, never as markup. The Content-Security-Policy allows
//! exactly this file's own style and script by hash, images only from inside
//! the file (the logo, `seqnix-mark-*.svg`) and nothing else, so even a
//! mistake in the escaping could not load or run anything. The style
//! and the script (`report.css`, `report.js`) are this project's own:
//! their hashes are computed here, nothing to update by hand. The page
//! draws the installed versions and the latest releases from structured
//! rows, the rest of the card from its text lines.
//!
//! The delimiter tag is read from `/dev/urandom`, and without it no report
//! is built rather than one with a guessable tag. A report that cannot be
//! written is one line in the tool's own words, exit code 1, and after a
//! check "the report was not built" carries the tool's own reason.

use crate::SourceError;
use crate::display::{
    BLIND_SPOTS, CveRisk, LABEL_HELP, LEVELS_NOTE, Older, ReleaseRows, View, action, card_lines,
    clean_block, confidence_of, cve_risks, export_header, finding_links, finding_type_text,
    fix_in_settings, installed_rows, installed_since, is_family, label_help, latest_rows,
    level_help, level_label, load_all, note_lines, pkg_cell, py_str, random_tag, release_views,
    sorted_findings, summary_bits, used_by_per_version,
};
use crate::findings::{
    CLOSED_BY_RECORD, CLOSED_GONE, CLOSED_STILL_INSTALLED, CLOSED_SWITCHED_OFF, FOUND_AGAIN,
    STALE_DAYS, effective_state, level_id, level_word,
};
use crate::json::{self, COMPACT, Map, Number, Value};
use crate::state::{spath, state_dir};
use crate::text::{clean, clean_value};
use crate::time::Timestamp;
use crate::tz::Zone;
use std::path::PathBuf;

pub const REPORT_CSS: &str = include_str!("report.css");
pub const REPORT_JS: &str = include_str!("report.js");
/// The helpers both pages share (`h()`, the clipboard).
pub const BASE_JS: &str = include_str!("base.js");
/// The settings page in the state directory, next to the report: the
/// report links to it by this name (`h()` of base.js allows this one link).
pub const SETTINGS_PAGE: &str = "settings.html";
/// The logo, for a light and for a dark page.
const MARK_LIGHT: &str = include_str!("seqnix-mark-light.svg");
const MARK_DARK: &str = include_str!("seqnix-mark-dark.svg");

/// An image inside the page itself: the only kind of image the CSP allows.
fn svg_url(svg: &str) -> String {
    format!(
        "data:image/svg+xml;base64,{}",
        crate::hash::base64(svg.as_bytes())
    )
}

/// The logo next to the page title (`.mark`), one per colour scheme (the
/// class "dark" of the root element, which base.js sets): a style block of
/// its own, hashed like the others.
fn mark_css() -> String {
    format!(
        ".mark{{background-image:url(\"{}\")}}\n.dark .mark{{background-image:url(\"{}\")}}\n",
        svg_url(MARK_LIGHT),
        svg_url(MARK_DARK)
    )
}

/// The one script block of a page: the shared helpers and the page's own
/// code in one function in strict mode (one hash in the CSP).
pub fn page_script(js: &str) -> String {
    format!("(function () {{\n'use strict';\n{BASE_JS}{js}}})();\n")
}

/// A whole page: one style block per entry of `styles` and one for the logo,
/// the data as JSON, one script. The CSP allows exactly these blocks by hash,
/// images only from inside the page (the logo and the tab icon), and turns
/// on Trusted Types; no request leaves the page.
pub fn page_html(title: &str, styles: &[&str], data: &Value, js: &str) -> String {
    let script = page_script(js);
    let mark = mark_css();
    let styles: Vec<&str> = styles.iter().copied().chain([mark.as_str()]).collect();
    let style_hashes: Vec<String> = styles.iter().map(|c| format!("'{}'", sri(c))).collect();
    let csp = format!(
        "default-src 'none'; base-uri 'none'; form-action 'none'; img-src data:; style-src {}; script-src '{}'; require-trusted-types-for 'script'; trusted-types 'none'",
        style_hashes.join(" "),
        sri(&script)
    );
    let style_blocks: String = styles
        .iter()
        .map(|c| format!("<style>{c}</style>\n"))
        .collect();
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n\
         <title>{title}</title>\n\
         <link rel=\"icon\" type=\"image/svg+xml\" href=\"{icon_light}\" media=\"(prefers-color-scheme: light)\">\n\
         <link rel=\"icon\" type=\"image/svg+xml\" href=\"{icon_dark}\" media=\"(prefers-color-scheme: dark)\">\n\
         {style_blocks}</head>\n<body>\n<main id=\"app\"></main>\n<div id=\"toast\" role=\"status\"></div>\n\
         <script type=\"application/json\" id=\"data\">{}</script>\n\
         <script>{script}</script>\n</body>\n</html>\n",
        json_for_html(data),
        icon_light = svg_url(MARK_LIGHT),
        icon_dark = svg_url(MARK_DARK),
    )
}

/// JSON that cannot close its `<script>` element or start markup.
pub fn json_for_html(v: &Value) -> String {
    json::dump(v, COMPACT)
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn sri(text: &str) -> String {
    format!(
        "sha256-{}",
        crate::hash::base64(&crate::hash::sha256(text.as_bytes()))
    )
}

fn damaged() -> SourceError {
    SourceError("the local copy of the findings history is damaged".into())
}

fn s(v: impl Into<String>) -> Value {
    Value::String(v.into())
}

fn list(items: Vec<Value>) -> Value {
    Value::Array(items)
}

fn number(x: f64) -> Value {
    Number::from_f64(x).map_or(Value::Null, Value::Number)
}

/// One CVE of a finding for the page: `id`, `kev` (the day it was added,
/// empty when it is not in KEV), `ransom`, `epss` and `pct` (0 to 1, null
/// when unknown), `cvss` (null when unscored) and `av` (N, A, L, P or empty).
fn risk(c: CveRisk) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), s(clean(&c.id, 40)));
    let (kev, ransom) = c.kev.unwrap_or_default();
    m.insert("kev".into(), s(clean(&kev, 20)));
    m.insert("ransom".into(), Value::Bool(ransom));
    let (epss, pct) = c
        .epss
        .map_or((Value::Null, Value::Null), |(e, p)| (number(e), number(p)));
    m.insert("epss".into(), epss);
    m.insert("pct".into(), pct);
    let (cvss, av) = c
        .cvss
        .map_or((Value::Null, None), |(x, av)| (number(x), av));
    m.insert("cvss".into(), cvss);
    m.insert("av".into(), s(av.map(String::from).unwrap_or_default()));
    Value::Object(m)
}

/// A level word of a history event as `[id, label]`, the label as on the
/// level badges (`HIGH`, `CRIT`).
fn history_level(word: &str) -> Option<Value> {
    let id = level_id(word)?;
    Some(list(vec![s(id), s(level_label(id)?)]))
}

/// What a history event says, split for the page: what happened, a note
/// beside it and the levels it names. Only the texts the tool writes are
/// split: about a level ("found, level: W", "level set: W", "level
/// raised|lowered: W → W"), a finding back ("Found again") and a closing
/// ("Closed", its reason the note). Any other text is shown whole, first
/// letter capital, with no note and no levels.
fn history_event(text: &str) -> (String, String, Vec<Value>) {
    let closed = match text {
        FOUND_AGAIN => Some(("Found again", "")),
        CLOSED_GONE => Some(("Closed", "package updated or removed")),
        CLOSED_STILL_INSTALLED => Some((
            "Closed",
            "no longer matched, the installed version is the same",
        )),
        CLOSED_BY_RECORD => Some((
            "Closed",
            "the CVE record says the installed version is not affected",
        )),
        CLOSED_SWITCHED_OFF => Some((
            "Closed",
            "the source that found it was switched off in the settings",
        )),
        _ => None,
    };
    if let Some((what, note)) = closed {
        return (what.to_string(), note.to_string(), Vec::new());
    }
    let one = [("found, level: ", "Found"), ("level set: ", "Level set")]
        .into_iter()
        .find_map(|(head, what)| Some((what, vec![history_level(text.strip_prefix(head)?)?])));
    let moved = || {
        [
            ("level raised: ", "Level raised"),
            ("level lowered: ", "Level lowered"),
        ]
        .into_iter()
        .find_map(|(head, what)| {
            let (was, now) = text.strip_prefix(head)?.split_once(" \u{2192} ")?;
            Some((what, vec![history_level(was)?, history_level(now)?]))
        })
    };
    if let Some((what, levels)) = one.or_else(moved) {
        return (what.to_string(), String::new(), levels);
    }
    let mut c = text.chars();
    let what = c
        .next()
        .map(|x| x.to_uppercase().chain(c).collect())
        .unwrap_or_default();
    (what, String::new(), Vec::new())
}

/// The rows of a finding's history table, oldest first: `day`, `what`,
/// `note` and `levels` (see [`history_event`]). Empty for a history of one
/// event ("found, level: X"), which only repeats the row's date and level.
fn history_rows(v: &View, f: &Map) -> Result<Vec<Value>, SourceError> {
    let Some(Value::Array(events)) = f.get("events") else {
        return Err(damaged());
    };
    if events.len() < 2 {
        return Ok(Vec::new());
    }
    let mut rows = Vec::new();
    for e in events {
        let e = e.as_object().ok_or_else(damaged)?;
        let text = clean(&py_str(e.get("text").ok_or_else(damaged)?)?, 500);
        let (what, note, levels) = history_event(&text);
        let mut m = Map::new();
        m.insert("day".into(), s(v.local_day(e.get("at"))));
        m.insert("what".into(), s(what));
        m.insert("note".into(), s(note));
        m.insert("levels".into(), list(levels));
        rows.push(Value::Object(m));
    }
    Ok(rows)
}

/// Whether any row of this status is one [`fix_in_settings`] names.
fn settings_to_fix(status: Option<&Map>) -> bool {
    status
        .and_then(|st| st.get("sources"))
        .and_then(Value::as_object)
        .is_some_and(|src| {
            src.iter()
                .any(|(name, row)| row.as_object().is_some_and(|r| fix_in_settings(name, r)))
        })
}

/// The page for this status, history and ignore list. `settings_page`:
/// a settings page was written next to it, and a row the settings fix
/// links to it.
pub fn build_report(
    v: &View,
    status: Option<&Map>,
    store: &Map,
    ignores: &Map,
    settings_page: bool,
    levels_shown: &[&str],
) -> Result<String, SourceError> {
    let empty = Map::new();
    let st = status.unwrap_or(&empty);
    let notes: Vec<Value> = note_lines(st)?.into_iter().map(s).collect();
    let mut findings = Vec::new();
    for f in sorted_findings(store)? {
        let state = effective_state(f, ignores)?;
        // The page shows the reason of an ignore, its copy text does not.
        let card = card_lines(v, f, ignores, false, true, false)?;
        let rows = installed_rows(f)?;
        // "Used by" is drawn in the version table when there are users per
        // version, else it stays a line (an older history, a closed finding).
        let per_version = used_by_per_version(f, &rows).is_some();
        // The rows the page draws itself (versions, latest releases, what to
        // do, links, level and state in the summary) leave the plain list.
        // Type, Vulnerability and Confidence come as values (`type`, `cves`,
        // `confidence`), the state of a closed or ignored finding stays a
        // line (it carries the day it was closed).
        // "First seen" is the row's last column, and "last seen" of an open
        // finding is just the last check (a closed one has its day in State).
        // The history is a table of its own (`history`): its label line and
        // its nested event lines ("  - ") leave the list.
        let mut lines = Vec::new();
        let mut what = String::new();
        for line in &card {
            if line.starts_with("  ") || line == "- History:" {
                continue;
            }
            let rest: String = line.chars().skip(2).collect();
            let (key, val) = rest.split_once(": ").unwrap_or((rest.as_str(), ""));
            let drawn = matches!(
                key,
                "Links"
                    | "Level"
                    | "Installed"
                    | "Was installed"
                    | "Programs that contain it"
                    | "Programs that contained it"
                    | "Type"
                    | "Vulnerability"
                    | "Confidence"
                    | "First seen"
            ) || (key == "State" && state == "open")
                || (key == "Used by" && per_version)
                || key.starts_with("In the latest ")
                || key.starts_with("In the newest ");
            if key == "What to do" {
                what = clean(val, 1500);
            } else if !drawn {
                // kernel.org is the only source of this version: the page says
                // so behind the row's "?" (`LINE_HELP` in report.js).
                let val = match key {
                    "Fixed in kernel" => val
                        .strip_suffix(" (according to kernel.org)")
                        .unwrap_or(val),
                    _ => val,
                };
                if key == "Present in" {
                    // The terminal keeps the generation numbers, the page
                    // only the day (`installed_since`).
                    if let Some(day) = installed_since(f) {
                        lines.push(list(vec![s("Installed since"), s(clean(&day, 200))]));
                    }
                    continue;
                }
                lines.push(list(vec![s(key), s(clean(val, 1500))]));
            }
        }
        let mut versions = Vec::new();
        for r in rows {
            let mut m = Map::new();
            m.insert("name".into(), s(clean(&r.name, 200)));
            m.insert("version".into(), s(clean(&r.version, 200)));
            m.insert("verdict".into(), s(r.verdict));
            m.insert("where".into(), s(r.place));
            let users = match r.users {
                Value::Array(a) => list(
                    a.iter()
                        .map(|x| s(clean(x.as_str().unwrap_or_default(), 200)))
                        .collect(),
                ),
                other => other,
            };
            m.insert("users".into(), users);
            let services = match r.services {
                Value::Array(a) => list(
                    a.iter()
                        .map(|x| s(clean(x.as_str().unwrap_or_default(), 200)))
                        .collect(),
                ),
                other => other,
            };
            m.insert("services".into(), services);
            versions.push(Value::Object(m));
        }
        let mut latest = Vec::new();
        for (label, release, rows) in latest_rows(f)? {
            let mut m = Map::new();
            m.insert("label".into(), s(clean(&label, 40)));
            m.insert("release".into(), s(clean(&release, 200)));
            m.insert(
                "rows".into(),
                list(
                    rows.into_iter()
                        .map(|(name, version, key, tip)| {
                            list(vec![
                                s(clean(&name, 200)),
                                s(clean(&version, 200)),
                                s(key),
                                s(tip),
                            ])
                        })
                        .collect(),
                ),
            );
            latest.push(Value::Object(m));
        }
        let level = f.get("level").and_then(Value::as_str).ok_or_else(damaged)?;
        let id = f.get("id").and_then(Value::as_str).ok_or_else(damaged)?;
        let pname = py_str(f.get("pname").ok_or_else(damaged)?)?;
        let label = level_label(level).ok_or_else(damaged)?;
        let mut cves = Vec::new();
        for c in f
            .get("cves")
            .and_then(Value::as_array)
            .ok_or_else(damaged)?
        {
            cves.push(
                c.get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(damaged)?
                    .to_string(),
            );
        }
        let ftype = f.get("type").and_then(Value::as_str).ok_or_else(damaged)?;
        let type_words = finding_type_text(f)?;
        let first = cves
            .first()
            .cloned()
            .unwrap_or_else(|| type_words.unwrap_or_default().to_string());
        let cve = if cves.len() > 1 {
            format!("{first} +{}", cves.len().saturating_sub(1))
        } else {
            first
        };
        let mut md_lines = vec![format!("## {id} · {label} · {pname}")];
        md_lines.extend(card_lines(v, f, ignores, false, true, true)?);
        md_lines.push(String::new());
        let mut members = Vec::new();
        if let Some(m) = f.get("members").filter(|m| m.truthy()) {
            for x in m.as_array().ok_or_else(damaged)? {
                members.push(x.as_str().ok_or_else(damaged)?.to_string());
            }
        }
        let title = clean_value(f.get("title"), 200).replace('`', "'");
        let links = finding_links(v, f)?
            .into_iter()
            .map(|(a, b, c)| list(vec![s(a), s(b), s(c)]))
            .collect();
        let search = clean(
            &[
                id.to_string(),
                pname.clone(),
                members.join(" "),
                cves.join(" "),
            ]
            .join(" "),
            4000,
        )
        .to_lowercase();
        let mut m = Map::new();
        m.insert("id".into(), s(id));
        m.insert("level".into(), s(level));
        m.insert("level_label".into(), s(label));
        m.insert("state".into(), s(state));
        m.insert("since".into(), s(v.local_day(f.get("first_seen"))));
        m.insert("pkg".into(), s(pkg_cell(f)?));
        let family = is_family(f)?;
        m.insert("family".into(), Value::Bool(family));
        // The engine a family finding is about: its row names the engine,
        // never the one program here that carries it (ferdium was once shown
        // as the package of a Chromium entry). Our own label (`FAMILIES`).
        m.insert(
            "family_name".into(),
            s(if family {
                clean_value(f.get("family"), 80)
            } else {
                String::new()
            }),
        );
        m.insert("cve".into(), s(cve));
        m.insert(
            "tags".into(),
            // Each label with what it means (empty for a label the help
            // does not know: the page then shows it without a tip).
            list(
                summary_bits(f)?
                    .into_iter()
                    .map(|t| {
                        let help = label_help(&t).unwrap_or_default();
                        list(vec![s(t), s(help)])
                    })
                    .collect(),
            ),
        );
        m.insert("title".into(), s(title));
        m.insert("type".into(), s(type_words.unwrap_or(ftype)));
        let (conf, conf_text) = confidence_of(f)?;
        m.insert(
            "confidence".into(),
            list(vec![s(clean(&conf, 40)), s(clean(&conf_text, 300))]),
        );
        m.insert(
            "cves".into(),
            list(cve_risks(f)?.into_iter().map(risk).collect()),
        );
        m.insert("action".into(), s(action(f)?.0));
        m.insert("lines".into(), list(lines));
        m.insert("history".into(), list(history_rows(v, f)?));
        m.insert("what".into(), s(what));
        m.insert("versions".into(), list(versions));
        m.insert("latest".into(), list(latest));
        // The update wait (delayed.rs): per channel the newest release and
        // the release N days old, only while it is on.
        let rel = |r: &ReleaseRows| {
            let mut x = Map::new();
            x.insert("release".into(), s(clean(&r.release, 200)));
            x.insert(
                "published".into(),
                s(if r.published.is_some() {
                    v.local_day(r.published.as_ref())
                } else {
                    String::new()
                }),
            );
            x.insert(
                "rows".into(),
                list(
                    r.rows
                        .iter()
                        .map(|(name, version, key)| {
                            list(vec![
                                s(clean(name, 200)),
                                s(clean(version, 200)),
                                s(key.as_str()),
                            ])
                        })
                        .collect(),
                ),
            );
            Value::Object(x)
        };
        let mut releases = Vec::new();
        for view in release_views(f) {
            let mut x = Map::new();
            x.insert("label".into(), s(clean(&view.label, 40)));
            x.insert("days".into(), Value::from(view.days));
            x.insert(
                "newest".into(),
                view.newest.as_ref().map_or(Value::Null, rel),
            );
            let older = match &view.older {
                Older::Rows(r) => rel(r),
                Older::NoneOldEnough => Value::from("none"),
                Older::Unknown => Value::from("unknown"),
            };
            x.insert("older".into(), older);
            releases.push(Value::Object(x));
        }
        m.insert("releases".into(), list(releases));
        m.insert("links".into(), list(links));
        m.insert("md".into(), s(clean_block(&md_lines.join("\n"))));
        m.insert("search".into(), s(search));
        findings.push(Value::Object(m));
    }
    let mut sources = Vec::new();
    let bad = || SourceError("the local copy of the status is damaged".into());
    if let Some(src) = st.get("sources").filter(|x| x.truthy()) {
        for (name, row) in src.as_object().ok_or_else(bad)?.iter() {
            let row = row.as_object().ok_or_else(bad)?;
            let text = |k: &str, limit: usize| -> Result<String, SourceError> {
                Ok(clean_value(row.get(k), limit))
            };
            let mut m = Map::new();
            m.insert("name".into(), s(clean(name, 40)));
            m.insert(
                "ok".into(),
                Value::Bool(row.get("ok").is_some_and(Value::truthy)),
            );
            m.insert("detail".into(), s(text("detail", 300)?));
            m.insert("error".into(), s(text("error", 300)?));
            let ok_at = match row.get("ok_at").filter(|x| x.truthy()) {
                Some(at) => v.local_day(Some(at)),
                None => String::new(),
            };
            m.insert("ok_at".into(), s(ok_at));
            m.insert(
                "fix_in_settings".into(),
                Value::Bool(fix_in_settings(name, row)),
            );
            // Whether a check without it is no full check.
            m.insert(
                "needed".into(),
                Value::Bool(crate::check::CRITICAL_SOURCES.contains(&name) || name == "settings"),
            );
            sources.push(Value::Object(m));
        }
    }
    let mut words = Map::new();
    let mut level_texts = Vec::new();
    for l in ["critical", "high", "watch", "info"] {
        words.insert(l.into(), s(level_word(l).unwrap_or(l)));
        level_texts.push(list(vec![
            s(l),
            s(level_label(l).unwrap_or(l)),
            s(level_help(l).unwrap_or_default()),
        ]));
    }
    // The help of the page: what each level and each label means.
    let mut help = Map::new();
    help.insert("note".into(), s(LEVELS_NOTE));
    help.insert("levels".into(), list(level_texts));
    help.insert(
        "labels".into(),
        list(
            LABEL_HELP
                .iter()
                .map(|(name, text)| list(vec![s(*name), s(*text)]))
                .collect(),
        ),
    );
    let last = st.get("last_success").filter(|x| x.truthy());
    let mut data = Map::new();
    // When the page was built, for "built 2 h ago" on the page.
    data.insert("generated".into(), s(v.now.iso()));
    data.insert(
        "generated_local".into(),
        s(v.local_minute(Some(&s(v.now.iso())))),
    );
    data.insert(
        "last_success".into(),
        last.cloned().unwrap_or_else(|| s("")),
    );
    data.insert(
        "last_success_local".into(),
        s(v.local_minute(st.get("last_success"))),
    );
    data.insert(
        "stale_days".into(),
        Value::Number(Number::from_i64(STALE_DAYS)),
    );
    data.insert("sources".into(), list(sources));
    data.insert("settings_page".into(), Value::Bool(settings_page));
    // The releases of each label side by side (check.rs release_table):
    // every value as text, cleaned again, whatever the file holds.
    let mut releases = Vec::new();
    if let Some(t) = st.get("releases").and_then(Value::as_object) {
        for (label, row) in t.iter() {
            let Some(row) = row.as_object() else {
                continue;
            };
            let mut m = Map::new();
            m.insert("label".into(), s(clean(label, 40)));
            for k in ["channel", "newest", "lagged", "pinned"] {
                if let Some(x) = row.get(k) {
                    m.insert(k.into(), s(clean_value(Some(x), 80)));
                }
            }
            if let Some(d) = row.get("days").and_then(Value::as_i64) {
                m.insert("days".into(), Value::from(d));
            }
            releases.push(Value::Object(m));
        }
    }
    data.insert("releases".into(), list(releases));
    data.insert("notes".into(), list(notes));
    data.insert("blind".into(), s(BLIND_SPOTS));
    data.insert("level_words".into(), Value::Object(words));
    // The levels the page opens with (`report_levels`).
    data.insert(
        "levels_shown".into(),
        list(levels_shown.iter().copied().map(s).collect()),
    );
    // The one threshold the page colours by, from the rule itself.
    data.insert(
        "epss_threshold".into(),
        Number::from_f64(crate::display::epss_threshold_used()).map_or(Value::Null, Value::Number),
    );
    data.insert("help".into(), Value::Object(help));
    data.insert("findings".into(), list(findings));
    data.insert(
        "header_md".into(),
        s(clean_block(&export_header(v, status)?.join("\n"))),
    );
    // A demo page (`SEQNIX_TEST_DEMO`, which only `just demo-page` sets,
    // never a field of the state: a real report must never stop counting
    // time): the page counts from when it was built instead of the reader's
    // clock, made-up CVE numbers get no links, and the tag is fixed, so the
    // same state gives the same bytes (docs/demo.html is kept current).
    let demo = std::env::var_os("SEQNIX_TEST_DEMO").is_some_and(|x| !x.is_empty());
    data.insert("demo".into(), Value::Bool(demo));
    let tag = if demo {
        "demo".to_string()
    } else {
        random_tag()?
    };
    data.insert("tag".into(), s(tag));
    Ok(page_html(
        "seqnix",
        &[REPORT_CSS],
        &Value::Object(data),
        REPORT_JS,
    ))
}

/// Why the report could not be written.
#[derive(Debug)]
pub enum ReportError {
    /// The state could not be read (a message for the user).
    State(SourceError),
    /// The file could not be written.
    Write(std::io::Error),
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReportError::State(e) => write!(f, "{e}"),
            ReportError::Write(e) => write!(f, "{}", crate::state::os_error_text(e)),
        }
    }
}

/// Build the report from the state on disk and replace `report.html`
/// (temporary file, synced, 0600, renamed).
pub fn write_report(now: Timestamp, zone: &Zone) -> Result<PathBuf, ReportError> {
    let st = load_all().map_err(ReportError::State)?;
    let v = View {
        now,
        zone,
        color: false,
        out: String::new(),
    };
    // A row the settings fix links to the settings page, written here so
    // the link always has a page, and a fresh one. It is a help: a page
    // that cannot be built or written costs the link, not the report.
    let settings_page = settings_to_fix(st.status.as_ref())
        && crate::settings::build_settings_page(&v)
            .ok()
            .is_some_and(|page| write_page(SETTINGS_PAGE, &page).is_ok());
    // Settings that cannot be read open the page as before: their problem
    // is a status row of its own.
    let levels = crate::config::load_config().map_or_else(
        |_| crate::config::REPORT_LEVELS.to_vec(),
        |c| c.report_levels.clone(),
    );
    let html = build_report(
        &v,
        st.status.as_ref(),
        &st.store,
        &st.ignores,
        settings_page,
        &levels,
    )
    .map_err(ReportError::State)?;
    write_page("report.html", &html).map_err(ReportError::Write)
}

/// Replace `name` in the state directory with `html` (temporary file,
/// synced, 0600, renamed; the directory 0700).
pub fn write_page(name: &str, html: &str) -> std::io::Result<PathBuf> {
    use std::fs::{DirBuilder, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let path = spath(name);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state_dir())?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(html.as_bytes())?;
        f.flush()?;
        f.sync_all()?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp, &path)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(path)
}

/// A report built after a change made by a command: a defect or a failure
/// there is not that command's. It is said on stderr.
pub fn refresh_report(now: Timestamp, zone: &Zone) {
    crate::check::CONTAINED.store(true, std::sync::atomic::Ordering::SeqCst);
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| write_report(now, zone)));
    crate::check::CONTAINED.store(false, std::sync::atomic::Ordering::SeqCst);
    // Said, not hidden: an old report would still show the old state.
    let problem = match built {
        Ok(Ok(_)) => return,
        Ok(Err(e)) => e.to_string(),
        Err(_) => "a defect in this tool".to_string(),
    };
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr(),
        "seqnix: the report was not rebuilt ({problem})"
    );
}

/// `html`: build the report, print its path, open it when asked.
pub fn html(v: &mut View, open: bool) -> Result<i32, ReportError> {
    let path = write_report(v.now, v.zone)?;
    // A blank line first: run after a check, the path stood right under
    // its last line. The path alone said neither what it is nor how to
    // open it.
    v.say("");
    v.say(&format!("HTML report: {}", path.display()));
    v.say("  open it in the default browser: seqnix html --open");
    if open {
        open_in_browser(v, &path);
    }
    Ok(0)
}

/// Hand a page to xdg-open; a failure is said in the tool's words.
pub fn open_in_browser(v: &mut View, path: &std::path::Path) {
    use std::process::{Command, Stdio};
    if let Err(e) = Command::new("xdg-open")
        .arg(path)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let text = match e.kind() {
            std::io::ErrorKind::NotFound => {
                "[Errno 2] No such file or directory: 'xdg-open'".to_string()
            }
            std::io::ErrorKind::PermissionDenied => {
                "[Errno 13] Permission denied: 'xdg-open'".to_string()
            }
            _ => "the program could not be started".to_string(),
        };
        v.say(&format!(
            "could not open the browser ({text}), open the file yourself"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every label a finding can carry is explained in the report's help.
    #[test]
    fn every_label_has_help() {
        for label in [
            "malicious code",
            "possible malicious code",
            "exploited since 2026-10-25",
            "EPSS 31%",
            "fixed after a reboot",
            "fixed in the built generation, a reboot is needed",
            "fixed in 6.18.60",
            "an update fixes it",
            "no fix in the channels yet",
            "version not confirmed",
            "closed",
            "ignored",
        ] {
            assert!(label_help(label).is_some_and(|t| !t.is_empty()), "{label}");
        }
        assert!(label_help("something new").is_none());
        for level in ["critical", "high", "watch", "info"] {
            assert!(level_help(level).is_some(), "{level}");
        }
    }

    #[test]
    fn data_cannot_close_its_script() {
        let mut m = Map::new();
        m.insert("t".into(), s("</script><img src=x onerror=1>&\u{2028}"));
        let out = json_for_html(&Value::Object(m));
        assert!(!out.contains('<') && !out.contains('>') && !out.contains('&'));
        assert!(!out.contains('\u{2028}'));
    }

    /// Only the tool's own texts are split: the levels into the labels of
    /// the level badges, a closing into "Closed" and its reason. Anything
    /// else is shown whole.
    #[test]
    fn history_events_split_only_the_tools_own_texts() {
        let shown = |text: &str| {
            let (what, note, levels) = history_event(text);
            let levels: Vec<String> = levels
                .iter()
                .map(|l| match l {
                    Value::Array(a) => a
                        .iter()
                        .map(|x| x.as_str().unwrap_or("!"))
                        .collect::<Vec<_>>()
                        .join(":"),
                    _ => "!".into(),
                })
                .collect();
            format!("{what} ({note}) [{}]", levels.join(" "))
        };
        for (text, want) in [
            ("found, level: high", "Found () [high:HIGH]"),
            ("found, level: medium", "Found () [watch:MED]"),
            (
                "level raised: high \u{2192} critical",
                "Level raised () [high:HIGH critical:CRIT]",
            ),
            (
                "level lowered: critical \u{2192} low",
                "Level lowered () [critical:CRIT info:LOW]",
            ),
            ("level set: high", "Level set () [high:HIGH]"),
            ("level set: low", "Level set () [info:LOW]"),
            // Not texts this tool writes (a change from "?" is read as
            // "level set", check.rs old_level_event): shown whole.
            (
                "level raised: ? \u{2192} low",
                "Level raised: ? \u{2192} low () []",
            ),
            ("level set: ?", "Level set: ? () []"),
            ("level set: watch", "Level set: watch () []"),
            ("found, level: ?", "Found, level: ? () []"),
            ("found, level: watch", "Found, level: watch () []"),
            ("found, level: watchdog", "Found, level: watchdog () []"),
            (
                "level raised: high \u{2192} ?",
                "Level raised: high \u{2192} ? () []",
            ),
            (
                "level raised: high \u{2192} critical \u{2192} high",
                "Level raised: high \u{2192} critical \u{2192} high () []",
            ),
            ("found again", "Found again () []"),
            (
                "no longer found (package updated or removed)",
                "Closed (package updated or removed) []",
            ),
            (
                "no longer matched (the installed version is the same)",
                "Closed (no longer matched, the installed version is the same) []",
            ),
            (
                "the CVE record says the installed version is not affected",
                "Closed (the CVE record says the installed version is not affected) []",
            ),
            (
                "the source that found it was switched off in the settings",
                "Closed (the source that found it was switched off in the settings) []",
            ),
            // Only the whole text: one this tool did not write stays.
            ("found again later", "Found again later () []"),
            (
                "closed: the version is no longer installed",
                "Closed: the version is no longer installed () []",
            ),
            ("", " () []"),
        ] {
            assert_eq!(shown(text), want, "{text}");
        }
    }
}
