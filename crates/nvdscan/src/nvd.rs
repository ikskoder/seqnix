//! A CVE record reduced to what matching needs, the reduced copy of the
//! NVD, and the scan.
//!
//! vulnix's rules (`vulnerability.py`): only `cpeMatch` entries with
//! `vulnerable` exactly true, CPE 2.3 of type `a`; a version in the CPE is
//! an exact version (with its update part joined by `-`), otherwise the
//! range bounds become `>=x`, `>x`, `<=x`, `<x` strings, evaluated when a
//! package is matched. A record vulnix's parser skips (a CPE with fewer
//! than seven `:`, a CVSS score `float()` refuses) is skipped.
//!
//! Deliberate differences:
//!
//! - A record vulnix fails on makes the whole of vulnix fail, here only
//!   that record is unreadable ([`reduce`] gives an error, the feed reader
//!   counts it): one bad record from one CVE publisher must not switch the
//!   source off for everyone. The caller decides what an unreadable record
//!   costs.
//! - A range bound of one character (`>` with an empty version) makes the
//!   record unreadable at once; vulnix fails on it only when a package with
//!   that product is compared.
//! - A record kept with an id that is not text is unreadable (vulnix fails
//!   as soon as its database holds ids of two types, which every real feed
//!   would).
//! - A CVSS score in digits of another script is skipped (vulnix's
//!   `float()` reads it).
//! - A record with more than [`MAX_NODES`] versions is unreadable.
//! - The scan checks all package spellings and accepts CPE updates
//!   written without a dash, e.g. `10.6p1` for `10.6-p1`.
//! - Each node keeps where its configuration says it applies ([`Place`]),
//!   and the scan leaves out a node of [`Place::Elsewhere`]: vulnix counts
//!   "Chrome on Android" and "OpenSSH on Alpine Linux" against every
//!   machine. Working out the place never makes a record unreadable or
//!   skipped: anything it does not know is [`Place::Unclear`].

use crate::Error;
use crate::drv::{Package, patched_cves};
use crate::json::{self, Map, Value};
use crate::version::compare;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// The versions a CPE entry names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Spec {
    /// One version, compared as text.
    Exact(String),
    /// Bounds that must all hold, each `>=x`, `>x`, `<=x` or `<x`.
    Ranges(Vec<String>),
}

/// Where a node's configuration says the product is vulnerable, as far as
/// a NixOS machine goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// No condition, or a condition this machine meets for certain (an
    /// unversioned Linux kernel among the systems named).
    Any,
    /// Only on systems that are not Linux (Windows, macOS, iOS, Android
    /// and the like), by the CPE's target software or by every system a
    /// condition names.
    Elsewhere,
    /// A condition that may or may not hold here: a distribution, a
    /// kernel version, hardware, another program, a target this reading
    /// does not know, a shape of configuration it does not know.
    Unclear,
}

impl Place {
    /// The word the reduced copy keeps.
    pub fn word(self) -> &'static str {
        match self {
            Place::Any => "any",
            Place::Elsewhere => "elsewhere",
            Place::Unclear => "unclear",
        }
    }

    fn of_word(w: &str) -> Option<Place> {
        match w {
            "any" => Some(Place::Any),
            "elsewhere" => Some(Place::Elsewhere),
            "unclear" => Some(Place::Unclear),
            _ => None,
        }
    }

    /// Both conditions together: "elsewhere" wins, then "unclear".
    fn and(self, other: Place) -> Place {
        match (self, other) {
            (Place::Elsewhere, _) | (_, Place::Elsewhere) => Place::Elsewhere,
            (Place::Unclear, _) | (_, Place::Unclear) => Place::Unclear,
            _ => Place::Any,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub product: String,
    pub spec: Spec,
    pub place: Place,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cve {
    pub id: String,
    /// The record's `lastModified`, "" when it has none.
    pub modified: String,
    /// The CVSS 3 base score as the record writes it (vulnix's `cvssv3`),
    /// when it is a number.
    pub cvss: Option<String>,
    pub nodes: Vec<Node>,
}

/// What vulnix does with one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reduced {
    Keep(Cve),
    /// vulnix's parser raised `ValueError`: the record is left out.
    Skip,
}

/// More products and versions than this in one record make it unreadable
/// (the largest real record has a few thousand): matching walks a
/// record's nodes for every package with one of its products.
pub const MAX_NODES: usize = 50_000;

fn fails() -> Error {
    Error("an NVD feed has a record this tool could not read".into())
}

/// Python's `for x in v` where each `x` is then used as a dict: the items
/// of a list; an empty text or object gives none; anything else fails at
/// once (a non-empty text or object gives texts, which have no keys).
fn py_items(v: &Value) -> Result<&[Value], Error> {
    match v {
        Value::Array(items) => Ok(items),
        Value::String(s) if s.is_empty() => Ok(&[]),
        Value::Object(m) if m.is_empty() => Ok(&[]),
        _ => Err(fails()),
    }
}

/// `x.get(...)` and `key in x`: only an object has them.
fn obj(v: &Value) -> Result<&Map, Error> {
    v.as_object().ok_or_else(fails)
}

/// `x[key]`: present, or vulnix fails.
fn index<'a>(m: &'a Map, key: &str) -> Result<&'a Value, Error> {
    m.get(key).ok_or_else(fails)
}

/// `(\\:)+` replaced by `-`, as vulnix unquotes a CPE.
fn unquote(cpe: &str) -> String {
    let mut out = String::with_capacity(cpe.len());
    let mut rest = cpe;
    while !rest.is_empty() {
        if rest.starts_with("\\:") {
            while let Some(r) = rest.strip_prefix("\\:") {
                rest = r;
            }
            out.push('-');
        } else if let Some(c) = rest.chars().next() {
            out.push(c);
            rest = rest.get(c.len_utf8()..).unwrap_or_default();
        }
    }
    out
}

/// `parse_matches` for one `cpeMatch` list. Ok(None) when vulnix's parser
/// raises `ValueError` (the record is skipped).
fn parse_matches(
    cpe_match: &Value,
    nodes: &mut Vec<Node>,
    conf_place: Option<Place>,
) -> Result<Option<()>, Error> {
    for expr in py_items(cpe_match)? {
        let expr = obj(expr)?;
        if expr.get("vulnerable") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(criteria) = expr.get("criteria") else {
            continue;
        };
        let Value::String(criteria) = criteria else {
            return Err(fails());
        };
        let uri = unquote(criteria);
        let parts: Vec<&str> = uri.splitn(8, ':').collect();
        let [cpe, cpevers, typ, _vendor, product, vers, rev, _] = parts.as_slice() else {
            return Ok(None);
        };
        if *cpe != "cpe" || *cpevers != "2.3" || *typ != "a" {
            continue;
        }
        let spec = if !vers.is_empty() && *vers != "*" && *vers != "-" {
            if !rev.is_empty() && *rev != "*" && *rev != "-" {
                Spec::Exact(format!("{vers}-{rev}"))
            } else {
                Spec::Exact((*vers).to_string())
            }
        } else {
            let mut bounds = Vec::new();
            for (key, op) in [
                ("versionStartIncluding", ">="),
                ("versionStartExcluding", ">"),
                ("versionEndIncluding", "<="),
                ("versionEndExcluding", "<"),
            ] {
                match expr.get(key) {
                    None => {}
                    Some(Value::String(s)) => bounds.push(format!("{op}{s}")),
                    Some(_) => return Err(fails()),
                }
            }
            if bounds.is_empty() {
                continue;
            }
            if bounds.iter().any(|b| b.chars().count() < 2) {
                return Err(fails());
            }
            Spec::Ranges(bounds)
        };
        if nodes.len() >= MAX_NODES {
            return Err(fails());
        }
        nodes.push(Node {
            product: (*product).to_string(),
            spec,
            // A configuration of a shape this does not know says nothing,
            // not even that the CPE's own target is elsewhere: its parts
            // may be negated.
            place: conf_place.map_or(Place::Unclear, |p| p.and(target_place(criteria))),
        });
    }
    Ok(Some(()))
}

/// The fields of a CPE 2.3 name, split at each `:` that is not escaped by
/// a backslash; the escapes are kept. Used only to work out the place,
/// never for what vulnix reads (its own split is [`parse_matches`]').
fn cpe_fields(cpe: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in cpe.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == ':' {
            out.push(cpe.get(start..i).unwrap_or_default());
            start = i.saturating_add(1);
        }
    }
    out.push(cpe.get(start..).unwrap_or_default());
    out
}

/// A field that names nothing in particular: any value, or none.
fn open_field(f: &str) -> bool {
    f == "*" || f == "-"
}

/// Operating systems that are not Linux, as the NVD names them: as the
/// product of a CPE of type `o` (vendor and product) and as a CPE's target
/// software (`windows`, `macos`, `android`...). A fixed list of systems,
/// the same for every package: what a configuration names beyond it is
/// [`Place::Unclear`], never "elsewhere".
fn other_system(vendor: Option<&str>, product: &str) -> bool {
    const APPLE: [&str; 9] = [
        "macos",
        "mac_os_x",
        "mac_os",
        "iphone_os",
        "ipados",
        "ios",
        "watchos",
        "tvos",
        "visionos",
    ];
    let windows = product == "windows" || product.starts_with("windows_");
    match vendor {
        Some("microsoft") => windows,
        Some("apple") => APPLE.contains(&product),
        Some("google") => product == "android" || product == "chrome_os",
        Some(_) => product == "android",
        None => {
            windows || APPLE.contains(&product) || product == "android" || product == "chrome_os"
        }
    }
}

/// The place a vulnerable CPE's own fields give: its target software
/// (field 10) and target hardware (field 11).
fn target_place(criteria: &str) -> Place {
    let f = cpe_fields(criteria);
    let (Some(sw), Some(hw)) = (f.get(10), f.get(11)) else {
        return Place::Unclear;
    };
    let sw_place = if open_field(sw) || *sw == "linux" || *sw == "unix" {
        Place::Any
    } else if other_system(None, sw) {
        Place::Elsewhere
    } else {
        Place::Unclear
    };
    let hw_place = if open_field(hw) {
        Place::Any
    } else {
        Place::Unclear
    };
    sw_place.and(hw_place)
}

/// One system a condition node names: Linux for certain (the kernel with
/// no version), a system that is not Linux, or something else.
#[derive(Clone, Copy, PartialEq, Eq)]
enum System {
    Linux,
    Other,
    Unknown,
}

fn system_of(m: &Map) -> System {
    let Some(criteria) = m.get("criteria").and_then(Value::as_str) else {
        return System::Unknown;
    };
    let f = cpe_fields(criteria);
    let (Some(&"cpe"), Some(&"2.3"), Some(&"o"), Some(vendor), Some(product), Some(version)) =
        (f.first(), f.get(1), f.get(2), f.get(3), f.get(4), f.get(5))
    else {
        return System::Unknown;
    };
    let bounded = [
        "versionStartIncluding",
        "versionStartExcluding",
        "versionEndIncluding",
        "versionEndExcluding",
    ]
    .iter()
    .any(|k| m.contains_key(k));
    // Version, update, edition, language, software edition, target
    // software, target hardware, other: all open, or the kernel is a
    // particular one.
    let rest_open = f.len() == 13 && f.iter().skip(5).all(|x| open_field(x));
    if *vendor == "linux" && *product == "linux_kernel" {
        if open_field(version) && rest_open && !bounded {
            System::Linux
        } else {
            System::Unknown
        }
    } else if other_system(Some(vendor), product) {
        System::Other
    } else {
        System::Unknown
    }
}

/// Where a configuration says its vulnerable products apply. Read
/// leniently, after vulnix's own rules decided whether the record is read:
/// a shape this does not know is None (every node of it "unclear"), never
/// an error.
///
/// - Not an AND of nodes (one node, or nodes joined by OR): every
///   vulnerable CPE stands alone, [`Place::Any`].
/// - An AND of one node of vulnerable products and nodes of conditions
///   (CPEs that are not vulnerable): each condition node is a choice of
///   systems; it holds here when the unversioned Linux kernel (no other
///   field narrowed) is one of them, never when every one is a system that
///   is not Linux. All of them holding is "any", one that never holds is
///   "elsewhere", anything else (a distribution, a kernel version,
///   hardware, a program) "unclear"; so is an AND of two nodes of
///   vulnerable products (each needs the other).
/// - Shapes not known (None): a negated configuration or node, nested
///   children, an operator other than AND or OR, a node mixing vulnerable
///   and other CPEs, a node of several CPEs that is itself an AND, several
///   nodes without an operator.
fn conf_place(conf: &Map) -> Option<Place> {
    let Some(Value::Array(nodes)) = conf.get("nodes") else {
        return None;
    };
    let truthy = |v: &Value| v != &Value::Bool(false);
    if conf.get("negate").is_some_and(truthy) {
        return None;
    }
    let and = match conf.get("operator") {
        None if nodes.len() > 1 => return None,
        None => false,
        Some(o) => match o.as_str() {
            Some("AND") => true,
            Some("OR") => false,
            _ => return None,
        },
    };
    let mut vulnerable_nodes: usize = 0;
    let mut conditions: Vec<&Vec<Value>> = Vec::new();
    for node in nodes {
        let Value::Object(node) = node else {
            return None;
        };
        if node.get("negate").is_some_and(truthy) || node.contains_key("children") {
            return None;
        }
        let Some(Value::Array(list)) = node.get("cpeMatch") else {
            return None;
        };
        // OR, or AND of a single CPE (the same); anything else is a shape
        // not known.
        match node.get("operator").map(Value::as_str) {
            None | Some(Some("OR")) => {}
            Some(Some("AND")) if list.len() <= 1 => {}
            _ => return None,
        }
        let vulnerable = list
            .iter()
            .filter(|m| m.get("vulnerable") == Some(&Value::Bool(true)))
            .count();
        if vulnerable == 0 {
            conditions.push(list);
        } else {
            if vulnerable != list.len() {
                return None;
            }
            vulnerable_nodes = vulnerable_nodes.saturating_add(1);
        }
    }
    if !and {
        // Nodes joined by OR, or one node: the conditions, if any, join
        // nothing.
        return Some(Place::Any);
    }
    if vulnerable_nodes != 1 {
        return Some(Place::Unclear);
    }
    let mut place = Place::Any;
    for list in conditions {
        let systems: Vec<System> = list
            .iter()
            .map(|m| m.as_object().map_or(System::Unknown, system_of))
            .collect();
        let node_place = if systems.contains(&System::Linux) {
            Place::Any
        } else if !systems.is_empty() && systems.iter().all(|s| *s == System::Other) {
            Place::Elsewhere
        } else {
            Place::Unclear
        };
        place = place.and(node_place);
    }
    Some(place)
}

/// Python's `str.isspace()`.
fn py_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{0b}'
            | '\u{0c}'
            | '\r'
            | '\u{1c}'..='\u{1f}'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// ASCII digits with single `_` between them, at least one digit.
fn py_digits(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('_')
        && !s.ends_with('_')
        && !s.contains("__")
        && s.bytes().all(|b| b.is_ascii_digit() || b == b'_')
}

/// Does Python's `float()` accept this text.
fn py_float_text(s: &str) -> bool {
    let s = s.trim_matches(py_space);
    let s = s
        .strip_prefix('+')
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    let lower = s.to_ascii_lowercase();
    if matches!(lower.as_str(), "inf" | "infinity" | "nan") {
        return true;
    }
    let (mant, exp) = match s.find(['e', 'E']) {
        Some(i) => (s.get(..i).unwrap_or_default(), s.get(i.saturating_add(1)..)),
        None => (s, None),
    };
    if let Some(e) = exp {
        let e = e
            .strip_prefix('+')
            .or_else(|| e.strip_prefix('-'))
            .unwrap_or(e);
        if !py_digits(e) {
            return false;
        }
    }
    match mant.split_once('.') {
        None => py_digits(mant),
        Some((i, f)) => {
            (i.is_empty() || py_digits(i))
                && (f.is_empty() || py_digits(f))
                && !(i.is_empty() && f.is_empty())
        }
    }
}

/// `float(item["metrics"][key][0]["cvssData"]["baseScore"])` when
/// `metrics` holds `key`: Ok(true) read, Ok(false) a `ValueError`.
fn score(item: &Map, key: &str) -> Result<Option<bool>, Error> {
    let Some(Value::Object(metrics)) = item.get("metrics") else {
        return Ok(None);
    };
    let Some(list) = metrics.get(key) else {
        return Ok(None);
    };
    let first = match list {
        Value::Array(items) => items.first().ok_or_else(fails)?,
        _ => return Err(fails()),
    };
    let data = index(obj(first)?, "cvssData")?;
    let base = index(obj(data)?, "baseScore")?;
    match base {
        Value::Number(n) => n.as_f64().map(|_| Some(true)).ok_or_else(fails),
        Value::Bool(_) => Ok(Some(true)),
        Value::String(s) => Ok(Some(py_float_text(s))),
        _ => Err(fails()),
    }
}

/// One element of a feed's `vulnerabilities`, as vulnix's
/// `Vulnerability.parse(item["cve"])` takes it.
pub fn reduce(element: &Value) -> Result<Reduced, Error> {
    let item = obj(index(obj(element)?, "cve")?)?;
    let id = index(item, "id")?;
    let mut nodes = Vec::new();
    if let Some(confs) = item.get("configurations") {
        for conf in py_items(confs)? {
            let conf = obj(conf)?;
            let Some(list) = conf.get("nodes") else {
                continue;
            };
            let place = conf_place(conf);
            for node in py_items(list)? {
                let node = obj(node)?;
                let Some(m) = node.get("cpeMatch") else {
                    continue;
                };
                if parse_matches(m, &mut nodes, place)?.is_none() {
                    return Ok(Reduced::Skip);
                }
            }
        }
    }
    // In vulnix's order: the first `ValueError` ends the parse, so a later
    // score that would fail is never reached.
    if score(item, "cvssMetricV40")? == Some(false) {
        return Ok(Reduced::Skip);
    }
    let (v3, v3_key) = match score(item, "cvssMetricV31")? {
        Some(r) => (Some(r), "cvssMetricV31"),
        None => (score(item, "cvssMetricV30")?, "cvssMetricV30"),
    };
    if v3 == Some(false) || score(item, "cvssMetricV2")? == Some(false) {
        return Ok(Reduced::Skip);
    }
    if let Some(descs) = item.get("descriptions") {
        for d in py_items(descs)? {
            let d = obj(d)?;
            let en = match d.get("lang") {
                None => true,
                Some(v) => v.as_str() == Some("en"),
            };
            if en {
                index(d, "value")?;
                break;
            }
        }
    }
    let modified = item
        .get("lastModified")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let cvss = if v3 == Some(true) {
        item.get("metrics")
            .and_then(|m| m.get(v3_key))
            .and_then(Value::as_array)
            .and_then(<[Value]>::first)
            .and_then(|x| x.get("cvssData"))
            .and_then(|x| x.get("baseScore"))
            .and_then(Value::as_number)
            .map(json::Number::to_json)
    } else {
        None
    };
    // Checked last: vulnix takes any id, and fails only when it stores it.
    let Value::String(id) = id else {
        return Err(fails());
    };
    Ok(Reduced::Keep(Cve {
        id: id.clone(),
        modified,
        cvss,
        nodes,
    }))
}

/// The reduced copy of the NVD: one record per CVE.
#[derive(Clone, Debug, Default)]
pub struct Db {
    cves: Vec<Cve>,
    at: HashMap<String, usize>,
}

/// How a record that is already in the copy is replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replace {
    /// Always, as vulnix's database does.
    Always,
    /// Unless the record in the copy has a newer `lastModified`.
    UnlessOlder,
}

impl Db {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.cves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cves.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Cve> {
        self.cves.iter()
    }

    /// The records themselves, moved out: no copy of a large Db is made.
    pub fn into_cves(self) -> Vec<Cve> {
        self.cves
    }

    pub fn get(&self, id: &str) -> Option<&Cve> {
        self.at.get(id).and_then(|i| self.cves.get(*i))
    }

    pub fn put(&mut self, cve: Cve, how: Replace) {
        match self.at.get(&cve.id).copied() {
            Some(i) => {
                if let Some(slot) = self.cves.get_mut(i)
                    && (how == Replace::Always || cve.modified >= slot.modified)
                {
                    *slot = cve;
                }
            }
            None => {
                self.at.insert(cve.id.clone(), self.cves.len());
                self.cves.push(cve);
            }
        }
    }

    /// Drops a record (its newer version could not be read).
    pub fn remove(&mut self, id: &str) {
        let Some(i) = self.at.remove(id) else {
            return;
        };
        if i < self.cves.len() {
            self.cves.swap_remove(i);
            if let Some(moved) = self.cves.get(i) {
                self.at.insert(moved.id.clone(), i);
            }
        }
    }

    /// One line per record: `[id, lastModified, cvss or null, [[product,
    /// "=", version] or [product, "<", bound...]...]]`, after a first line
    /// the caller writes.
    pub fn save(&self, header: &Value) -> Vec<u8> {
        let style = json::Style {
            ascii: true,
            spaced: false,
            sort_keys: true,
        };
        let mut out = json::dump(header, style);
        out.push('\n');
        for c in &self.cves {
            let nodes: Vec<Value> = c
                .nodes
                .iter()
                .map(|n| {
                    let mut row =
                        vec![Value::from(n.product.as_str()), Value::from(n.place.word())];
                    match &n.spec {
                        Spec::Exact(v) => {
                            row.push("=".into());
                            row.push(v.as_str().into());
                        }
                        Spec::Ranges(bounds) => {
                            row.push("<".into());
                            row.extend(bounds.iter().map(|b| Value::from(b.as_str())));
                        }
                    }
                    Value::Array(row)
                })
                .collect();
            let line = Value::Array(vec![
                c.id.as_str().into(),
                c.modified.as_str().into(),
                c.cvss.as_deref().map_or(Value::Null, Value::from),
                Value::Array(nodes),
            ]);
            out.push_str(&json::dump(&line, style));
            out.push('\n');
        }
        out.into_bytes()
    }

    /// What [`Db::save`] wrote: the first line and the copy. Any other
    /// shape is an error, never an empty copy.
    pub fn load(data: &[u8]) -> Result<(Value, Db), Error> {
        Self::load_only(data, &|_| true)
    }

    /// [`Db::load`] keeping only the records whose id `keep` wants. The id
    /// is read from the start of the line ([`Db::save`] writes `["CVE-…",`),
    /// the rest of a line not wanted is not parsed: a check reads a few
    /// hundred records out of a few hundred thousand.
    pub fn load_only(data: &[u8], keep: &dyn Fn(&str) -> bool) -> Result<(Value, Db), Error> {
        let bad = || Error("the local copy of the NVD is damaged".into());
        let mut lines = data.split(|b| *b == b'\n');
        let header = json::parse(lines.next().ok_or_else(bad)?).map_err(|_| bad())?;
        let mut db = Db::new();
        let mut ended = false;
        for line in lines {
            if ended {
                return Err(bad());
            }
            if line.is_empty() {
                ended = true;
                continue;
            }
            let id = line
                .strip_prefix(b"[\"")
                .and_then(|rest| rest.split(|b| *b == b'"').next())
                .and_then(|id| std::str::from_utf8(id).ok())
                .ok_or_else(bad)?;
            if !keep(id) {
                continue;
            }
            let v = json::parse(line).map_err(|_| bad())?;
            let Some(
                [
                    Value::String(id),
                    Value::String(modified),
                    cvss,
                    Value::Array(rows),
                ],
            ) = v.as_array()
            else {
                return Err(bad());
            };
            let cvss = match cvss {
                Value::Null => None,
                Value::String(s) => Some(s.clone()),
                _ => return Err(bad()),
            };
            // Exactly as long as it is: a record is kept for the whole scan, and
            // the room a growing Vec leaves was 70 MB over 430 000 records.
            let mut nodes = Vec::with_capacity(rows.len());
            for row in rows {
                let row = row.as_array().ok_or_else(bad)?;
                let mut texts = row.iter().map(|x| x.as_str().map(str::to_string));
                let (Some(Some(product)), Some(Some(place))) = (texts.next(), texts.next()) else {
                    return Err(bad());
                };
                // A row without a place (a copy of reduction 1) is no row:
                // never read as "applies everywhere".
                let place = Place::of_word(&place).ok_or_else(bad)?;
                let Some(Some(kind)) = texts.next() else {
                    return Err(bad());
                };
                let rest: Option<Vec<String>> = texts.collect();
                let rest = rest.ok_or_else(bad)?;
                let spec = match (kind.as_str(), rest.as_slice()) {
                    ("=", [v]) => Spec::Exact(v.clone()),
                    ("<", bounds)
                        if !bounds.is_empty()
                            && bounds
                                .iter()
                                .all(|b| b.starts_with(['<', '>']) && b.chars().count() >= 2) =>
                    {
                        Spec::Ranges(bounds.to_vec())
                    }
                    _ => return Err(bad()),
                };
                nodes.push(Node {
                    product,
                    spec,
                    place,
                });
            }
            if db.at.contains_key(id) {
                return Err(bad());
            }
            db.put(
                Cve {
                    id: id.clone(),
                    modified: modified.clone(),
                    cvss,
                    nodes,
                },
                Replace::Always,
            );
        }
        if !ended {
            return Err(bad());
        }
        Ok((header, db))
    }
}

/// `in_range`: does `version` hold `bound`. An error for a bound of one
/// character, where vulnix fails.
fn in_range(version: &str, bound: &str) -> Result<bool, Error> {
    let mut chars = bound.chars();
    let (Some(op), Some(second)) = (chars.next(), chars.next()) else {
        return Err(Error("an NVD record has an empty version bound".into()));
    };
    let target = if second == '=' {
        let t = bound.get(2..).unwrap_or_default();
        if version == t {
            return Ok(true);
        }
        t
    } else {
        bound.get(1..).unwrap_or_default()
    };
    Ok(match op {
        '>' => compare(version, target) == Ordering::Greater,
        _ => compare(version, target) == Ordering::Less,
    })
}

fn exact_version(expected: &str, installed: &str) -> bool {
    expected == installed
        || expected.rsplit_once('-').is_some_and(|(base, update)| {
            update.starts_with(|c: char| c.is_ascii_alphabetic())
                && installed.strip_prefix(base) == Some(update)
        })
}

/// `Vulnerability.match`: does any node for `product` cover `version`.
/// With `honour_place`, a node of [`Place::Elsewhere`] covers nothing, so a
/// version is left out only when every node that would cover it is about
/// other systems.
fn covers(cve: &Cve, product: &str, version: &str, honour_place: bool) -> Result<bool, Error> {
    for n in &cve.nodes {
        if n.product != product || (honour_place && n.place == Place::Elsewhere) {
            continue;
        }
        match &n.spec {
            Spec::Exact(v) => {
                if v == version || (honour_place && exact_version(v, version)) {
                    return Ok(true);
                }
            }
            Spec::Ranges(bounds) => {
                let mut all = true;
                for b in bounds {
                    if !in_range(version, b)? {
                        all = false;
                        break;
                    }
                }
                if all {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// A version that reads as a release number: it starts with a digit and
/// is no snapshot or prerelease ("0-unstable-2025-01-01", "1.2-git",
/// "2.0pre1"). The version comparison puts text below numbers, so any
/// upper bound would cover such a version, fix or no fix.
fn release_like(version: &str) -> bool {
    let low = version.to_ascii_lowercase();
    version.starts_with(|c: char| c.is_ascii_digit())
        && !["unstable", "git", "nightly", "snapshot", "dev", "pre"]
            .iter()
            .any(|w| low.contains(w))
}

/// Does the record say that `version` is affected, by a node whose product
/// `is_product` takes. For raising a verdict only, so stricter than the
/// scan's rules:
///
/// - An exact version covers that version. Kept as "V-U" (the CPE's
///   version and update fields, "10.6-p1"), it also covers "VU" when U
///   starts with a letter, as nixpkgs writes OpenSSH 10.6p1.
/// - Only a node of [`Place::Any`]: a condition that may not hold here
///   (a distribution, hardware, another system) proves nothing.
/// - A range covers only with an upper bound ("<" or "<="): "from X on"
///   alone would stay true after every update. And only a version that
///   reads as a release number ([`release_like`]).
///
/// A record that does not cover a version says nothing about it.
pub fn affects(cve: &Cve, is_product: &dyn Fn(&str) -> bool, version: &str) -> Result<bool, Error> {
    for n in &cve.nodes {
        if !is_product(&n.product) || n.place != Place::Any {
            continue;
        }
        match &n.spec {
            Spec::Exact(v) => {
                if exact_version(v, version) {
                    return Ok(true);
                }
            }
            Spec::Ranges(bounds) => {
                if !release_like(version) || !bounds.iter().any(|b| b.starts_with('<')) {
                    continue;
                }
                let mut all = true;
                for b in bounds {
                    if !in_range_wide(version, b)? {
                        all = false;
                        break;
                    }
                }
                if all {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// A plain release number: digits and dots only ("1.10", "1.10.0").
fn plain(v: &str) -> bool {
    !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// [`in_range`], except that two plain release numbers are compared at one
/// width for lower and "less than" bounds (`1.10` is `1.10.0`, so "<1.10.0"
/// does not cover the fixed 1.10), as the CVE records are judged. Never
/// for "through" bounds ("<=1.10" says nothing of 1.10.1) or "after".
fn in_range_wide(version: &str, bound: &str) -> Result<bool, Error> {
    let (lower, target) = if let Some(t) = bound.strip_prefix(">=") {
        (true, t)
    } else if let Some(t) = bound.strip_prefix('<').filter(|t| !t.starts_with('=')) {
        (false, t)
    } else {
        return in_range(version, bound);
    };
    if !(plain(version) && plain(target)) {
        return in_range(version, bound);
    }
    let width = version.split('.').count().max(target.split('.').count());
    let pad = |v: &str| -> String {
        let mut parts: Vec<&str> = v.split('.').collect();
        while parts.len() < width {
            parts.push("0");
        }
        parts.join(".")
    };
    let ord = compare(&pad(version), &pad(target));
    Ok(if lower {
        ord != Ordering::Less
    } else {
        ord == Ordering::Less
    })
}

/// One node's versions in words: "chrome before 157.0.8103.50", "openssl
/// from 3.4.0 before 3.4.8", "openssh 10.6-p1", with ", on other systems
/// only" or ", under conditions" when its place is not "any".
pub fn node_text(n: &Node) -> String {
    let text = spec_text(n);
    match n.place {
        Place::Any => text,
        Place::Elsewhere => format!("{text}, on other systems only"),
        Place::Unclear => format!("{text}, under conditions"),
    }
}

fn spec_text(n: &Node) -> String {
    match &n.spec {
        Spec::Exact(v) => format!("{} {v}", n.product),
        Spec::Ranges(bounds) => {
            let words: Vec<String> = bounds
                .iter()
                .map(|b| {
                    for (op, word) in [
                        (">=", "from"),
                        ("<=", "through"),
                        (">", "after"),
                        ("<", "before"),
                    ] {
                        if let Some(v) = b.strip_prefix(op) {
                            return format!("{word} {v}");
                        }
                    }
                    b.clone()
                })
                .collect();
            format!("{} {}", n.product, words.join(" "))
        }
    }
}

/// The copy indexed by product, as vulnix's `by_product`.
pub struct Index<'a> {
    by_product: HashMap<&'a str, Vec<&'a Cve>>,
}

impl<'a> Index<'a> {
    pub fn new(db: &'a Db) -> Self {
        let mut by_product: HashMap<&str, Vec<&Cve>> = HashMap::new();
        for c in db.iter() {
            let mut seen: HashSet<&str> = HashSet::new();
            for n in &c.nodes {
                if seen.insert(n.product.as_str()) {
                    by_product.entry(n.product.as_str()).or_default().push(c);
                }
            }
        }
        Index { by_product }
    }

    /// `NVD.affected`: the CVEs whose nodes for `product` cover `version`.
    fn affected(
        &self,
        product: &str,
        version: &str,
        honour_place: bool,
    ) -> Result<Vec<&'a str>, Error> {
        let mut out = Vec::new();
        for c in self
            .by_product
            .get(product)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            if covers(c, product, version, honour_place)? {
                out.push(c.id.as_str());
            }
        }
        Ok(out)
    }
}

/// `product_candidates`: the name, with `_` for `-`, and both in lower
/// case, without repeats. Names are ASCII (store path names).
fn candidates(pname: &str) -> Vec<String> {
    let under = pname.replace('-', "_");
    let mut out: Vec<String> = Vec::new();
    for c in [
        pname.to_string(),
        under.clone(),
        pname.to_ascii_lowercase(),
        under.to_ascii_lowercase(),
    ] {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// A package the scan found something for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub name: String,
    pub pname: String,
    pub version: String,
    /// Sorted as text.
    pub cves: Vec<String>,
}

/// Check all spellings. Only the reference comparison stops at the
/// first nonempty result, which may contain no KEV at all.
fn check(index: &Index, p: &Package, honour_place: bool) -> Result<Vec<String>, Error> {
    let patched: HashSet<String> = patched_cves(&p.patches).into_iter().collect();
    let mut found = Vec::new();
    for cand in candidates(&p.pname) {
        found.extend(
            index
                .affected(&cand, &p.version, honour_place)?
                .into_iter()
                .filter(|id| !patched.contains(*id))
                .map(str::to_string),
        );
        if !honour_place && !found.is_empty() {
            break;
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// Scan a set of packages, without the nodes about other
/// systems ([`Place::Elsewhere`]). A package counts once per name,
/// version and patches. The hits are sorted by name and
/// version as vulnix prints them (ties, which vulnix leaves in an order
/// that changes between runs, by name and patches).
pub fn scan(db: &Db, packages: &[Package]) -> Result<Vec<Hit>, Error> {
    scan_with(db, packages, true)
}

/// [`scan`] as vulnix scans, every node counted wherever it applies: for
/// the comparison with vulnix only.
pub fn scan_as_vulnix(db: &Db, packages: &[Package]) -> Result<Vec<Hit>, Error> {
    scan_with(db, packages, false)
}

fn scan_with(db: &Db, packages: &[Package], honour_place: bool) -> Result<Vec<Hit>, Error> {
    let index = Index::new(db);
    let mut seen = HashSet::new();
    let mut hits: Vec<(Hit, &str)> = Vec::new();
    for p in packages {
        if !seen.insert((&p.name, &p.patches, honour_place.then_some(&p.version))) {
            continue;
        }
        let cves = check(&index, p, honour_place)?;
        if !cves.is_empty() {
            hits.push((
                Hit {
                    name: p.name.clone(),
                    pname: p.pname.clone(),
                    version: p.version.clone(),
                    cves,
                },
                p.patches.as_str(),
            ));
        }
    }
    hits.sort_by(|(a, ap), (b, bp)| {
        a.pname
            .cmp(&b.pname)
            .then_with(|| compare(&a.version, &b.version))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| ap.cmp(bp))
    });
    Ok(hits.into_iter().map(|(h, _)| h).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unreachable_case(r: &Result<Reduced, Error>) {
        assert!(matches!(r, Ok(Reduced::Keep(_))), "{r:?}");
    }

    fn rec(text: &str) -> Result<Reduced, Error> {
        reduce(&json::parse(text.as_bytes()).unwrap_or(Value::Null))
    }

    #[test]
    fn records() {
        let r = rec(
            r#"{"cve":{"id":"CVE-1","lastModified":"t","configurations":[{"nodes":[{"cpeMatch":[
            {"vulnerable":true,"criteria":"cpe:2.3:a:v:p\\:q:1.0:rc1:*:*:*:*:*"},
            {"vulnerable":true,"criteria":"cpe:2.3:a:v:r:*:*:*:*:*:*:*:*","versionStartIncluding":"1","versionEndExcluding":"2"},
            {"vulnerable":false,"criteria":"cpe:2.3:a:v:s:1:*:*:*:*:*:*:*"},
            {"vulnerable":true,"criteria":"cpe:2.3:o:v:t:1:*:*:*:*:*:*:*"},
            {"vulnerable":true,"criteria":"cpe:2.3:a:v:u:*:*:*:*:*:*:*:*"}]}]}]}}"#,
        );
        let Ok(Reduced::Keep(c)) = r else {
            unreachable_case(&r);
            return;
        };
        assert_eq!(c.nodes.len(), 2);
        assert_eq!(
            c.nodes.first().map(|n| &n.spec),
            Some(&Spec::Exact("1.0-rc1".into()))
        );
        assert_eq!(c.nodes.first().map(|n| n.product.as_str()), Some("p-q"));
        assert_eq!(
            rec(
                r#"{"cve":{"id":"CVE-2","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a"}]}]}]}}"#
            ),
            Ok(Reduced::Skip)
        );
        assert_eq!(
            rec(
                r#"{"cve":{"id":"CVE-3","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":"high"}}]}}}"#
            ),
            Ok(Reduced::Skip)
        );
        assert!(rec(r#"{"cve":{"id":"CVE-4","metrics":{"cvssMetricV31":[]}}}"#).is_err());
        assert!(rec(r#"{"cve":{}}"#).is_err());
        assert!(rec(r#"{"cve":{"id":"CVE-5","descriptions":[{"lang":"en"}]}}"#).is_err());
        assert!(py_float_text(" 1_0.5e-3 "));
        assert!(!py_float_text("1__0"));
        assert!(!py_float_text("."));
    }

    #[test]
    fn scanning() {
        let mut db = Db::new();
        db.put(
            Cve {
                id: "CVE-2024-0009".into(),
                modified: String::new(),
                cvss: None,
                nodes: vec![Node {
                    product: "foo_bar".into(),
                    spec: Spec::Ranges(vec![">=1.0".into(), "<2".into()]),
                    place: Place::Any,
                }],
            },
            Replace::Always,
        );
        let p = |name: &str, patches: &str| Package {
            name: name.into(),
            pname: "foo-bar".into(),
            version: name.rsplit('-').next().unwrap_or_default().into(),
            patches: patches.into(),
        };
        let hits = scan(
            &db,
            &[
                p("foo-bar-1.5", ""),
                p("foo-bar-2.0", ""),
                p("foo-bar-1.0", "x-CVE-2024-0009.patch"),
            ],
        );
        assert_eq!(hits.map(|h| h.len()), Ok(1));
        let mut both = Db::new();
        for (id, product) in [("CVE-2024-0001", "foo-bar"), ("CVE-2024-0002", "foo_bar")] {
            both.put(
                Cve {
                    id: id.into(),
                    modified: String::new(),
                    cvss: None,
                    nodes: vec![Node {
                        product: product.into(),
                        spec: Spec::Exact("1.5".into()),
                        place: Place::Any,
                    }],
                },
                Replace::Always,
            );
        }
        let pkgs = [p("foo-bar-1.5", "")];
        let count = |hits: Vec<Hit>| hits.iter().map(|h| h.cves.len()).sum::<usize>();
        assert_eq!(scan(&both, &pkgs).map(count), Ok(2));
        assert_eq!(scan_as_vulnix(&both, &pkgs).map(count), Ok(1));
        let saved = db.save(&Value::from("h"));
        let back = Db::load(&saved).map(|(h, d)| (h, d.len()));
        assert_eq!(back, Ok((Value::from("h"), 1)));
        assert!(Db::load(b"\"h\"\n[1]\n").is_err());
        assert_eq!(in_range("1", ">").map_err(|_| ()), Err(()));
    }

    #[test]
    fn raising() {
        let node = |product: &str, spec: Spec| Node {
            product: product.into(),
            spec,
            place: Place::Any,
        };
        let cve = Cve {
            id: "CVE-2026-1".into(),
            modified: String::new(),
            cvss: None,
            nodes: vec![
                node("openssh", Spec::Exact("10.6-p1".into())),
                node("baz", Spec::Ranges(vec!["<2.0".into()])),
                node("from", Spec::Ranges(vec![">=1.0".into()])),
                node("wide", Spec::Ranges(vec!["<1.10.0".into()])),
            ],
        };
        let on = |name: &'static str| move |p: &str| p == name;
        let ok = |name: &'static str, v: &str| affects(&cve, &on(name), v).unwrap_or(false);
        assert!(
            ok("openssh", "10.6p1") && ok("openssh", "10.6-p1"),
            "the update without the dash"
        );
        assert!(!ok("openssh", "10.6p2") && !ok("openssh", "10.6"));
        assert_eq!(covers(&cve, "openssh", "10.6p1", true), Ok(true));
        assert_eq!(covers(&cve, "openssh", "10.6p1", false), Ok(false));
        assert!(ok("baz", "1.5") && !ok("baz", "2.0"));
        assert!(
            !ok("wide", "1.10") && ok("wide", "1.9.9"),
            "1.10 is 1.10.0, the fixed version"
        );
        assert!(
            !ok("baz", "0-unstable-2025-01-01") && !ok("baz", "1.0pre1"),
            "no release number"
        );
        assert!(
            !ok("from", "1.5"),
            "a range without an upper bound never raises"
        );
        assert!(!ok("qux", "1.0"), "another product");
        assert_eq!(
            cve.nodes.get(1).map(node_text).as_deref(),
            Some("baz before 2.0")
        );
    }

    /// A record of one configuration, its nodes as JSON text.
    fn conf_rec(operator: Option<&str>, nodes: &str) -> Cve {
        let op = operator.map_or(String::new(), |o| format!(r#""operator":"{o}","#));
        let text =
            format!(r#"{{"cve":{{"id":"CVE-9","configurations":[{{{op}"nodes":[{nodes}]}}]}}}}"#);
        match rec(&text) {
            Ok(Reduced::Keep(c)) => c,
            other => {
                unreachable_case(&other);
                Cve {
                    id: String::new(),
                    modified: String::new(),
                    cvss: None,
                    nodes: Vec::new(),
                }
            }
        }
    }

    fn places(c: &Cve) -> Vec<Place> {
        c.nodes.iter().map(|n| n.place).collect()
    }

    const APP: &str = r#"{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionEndExcluding":"10.6"}]}"#;

    fn cond(cpes: &[&str]) -> String {
        let list: Vec<String> = cpes
            .iter()
            .map(|c| format!(r#"{{"vulnerable":false,"criteria":"{c}"}}"#))
            .collect();
        format!(
            r#"{{"operator":"OR","negate":false,"cpeMatch":[{}]}}"#,
            list.join(",")
        )
    }

    #[test]
    fn places_of_configurations() {
        let linux = "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*";
        let windows = "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*";
        let mac = "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*";
        let alpine = "cpe:2.3:o:alpinelinux:alpine_linux:*:*:*:*:*:*:*:*";
        let both = |c: &str| format!("{APP},{}", cond(&[c]));
        // No condition.
        assert_eq!(places(&conf_rec(None, APP)), vec![Place::Any]);
        // The OpenSSH record of 2026: on Alpine Linux only (musl, no PAM).
        assert_eq!(
            places(&conf_rec(Some("AND"), &both(alpine))),
            vec![Place::Unclear]
        );
        assert_eq!(
            places(&conf_rec(Some("AND"), &both(windows))),
            vec![Place::Elsewhere]
        );
        assert_eq!(
            places(&conf_rec(
                Some("AND"),
                &format!("{APP},{}", cond(&[windows, linux, mac]))
            )),
            vec![Place::Any],
            "Linux is one of the systems"
        );
        assert_eq!(
            places(&conf_rec(
                Some("AND"),
                &format!("{APP},{}", cond(&[windows, alpine]))
            )),
            vec![Place::Unclear],
            "a distribution is not known to hold or not"
        );
        assert_eq!(
            places(&conf_rec(
                Some("AND"),
                &both("cpe:2.3:o:linux:linux_kernel:5.10:*:*:*:*:*:*:*")
            )),
            vec![Place::Unclear],
            "a kernel version"
        );
        assert_eq!(
            places(&conf_rec(
                Some("AND"),
                &both("cpe:2.3:h:vendor:router:-:*:*:*:*:*:*:*")
            )),
            vec![Place::Unclear],
            "hardware"
        );
        assert_eq!(
            places(&conf_rec(Some("AND"), &format!("{APP},{APP}"))),
            vec![Place::Unclear, Place::Unclear],
            "two vulnerable products that need each other"
        );
        let negated = cond(&[linux]).replace(r#""negate":false"#, r#""negate":true"#);
        assert_eq!(
            places(&conf_rec(Some("AND"), &format!("{APP},{negated}"))),
            vec![Place::Unclear]
        );
        // Shapes not known: nothing is proven, and the CPE's own target
        // does not make them "elsewhere" either (the parts may be negated).
        let android = APP.replace("openssh:*:*:*:*:*:*:*:*", "openssh:*:*:*:*:*:android:*:*");
        let negated_conf = format!(
            r#"{{"cve":{{"id":"CVE-9","configurations":[{{"negate":true,"nodes":[{android}]}}]}}}}"#
        );
        assert!(
            matches!(rec(&negated_conf), Ok(Reduced::Keep(c)) if places(&c) == vec![Place::Unclear])
        );
        assert_eq!(
            places(&conf_rec(Some("XOR"), &android)),
            vec![Place::Unclear]
        );
        let odd = android.replace(r#""operator":"OR""#, r#""operator":"NAND""#);
        assert_eq!(
            places(&conf_rec(None, &odd)),
            vec![Place::Unclear],
            "a node operator not known, even with one CPE"
        );
        let two = APP
            .replace(r#""operator":"OR""#, r#""operator":"AND""#)
            .replace(
                "}]}",
                r#"},{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:other:*:*:*:*:*:*:*:*","versionEndExcluding":"2"}]}"#,
            );
        assert_eq!(
            places(&conf_rec(None, &two)),
            vec![Place::Unclear, Place::Unclear],
            "one node of two products that need each other"
        );
        assert_eq!(
            places(&conf_rec(
                Some("AND"),
                &both("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:s390x:*")
            )),
            vec![Place::Unclear],
            "the kernel on one kind of hardware"
        );
        // Conditions in an OR configuration join nothing.
        assert_eq!(
            places(&conf_rec(Some("OR"), &both(windows))),
            vec![Place::Any]
        );
        // The CPE's own target software and hardware.
        let target = |sw: &str, hw: &str| {
            let app = APP.replace(
                "openssh:*:*:*:*:*:*:*:*",
                &format!("openssh:*:*:*:*:*:{sw}:{hw}:*"),
            );
            places(&conf_rec(None, &app))
        };
        assert_eq!(target("android", "*"), vec![Place::Elsewhere]);
        assert_eq!(target("windows", "*"), vec![Place::Elsewhere]);
        assert_eq!(target("linux", "*"), vec![Place::Any]);
        assert_eq!(target("-", "-"), vec![Place::Any]);
        assert_eq!(
            target("python", "*"),
            vec![Place::Unclear],
            "unknown target"
        );
        assert_eq!(
            target("*", "arm64"),
            vec![Place::Unclear],
            "one architecture"
        );
        // An escaped colon does not move the fields.
        assert_eq!(cpe_fields(r"cpe:2.3:a:v:p\:q:1:*").get(4), Some(&r"p\:q"));
    }

    #[test]
    fn places_in_scan_raise_and_copy() {
        let node = |spec: &str, place: Place| Node {
            product: "chrome".into(),
            spec: Spec::Ranges(vec![spec.into()]),
            place,
        };
        // Chrome before 100 on Linux, before 120 on Windows only: 110 is
        // covered by the Windows branch alone.
        let cve = Cve {
            id: "CVE-2026-2".into(),
            modified: String::new(),
            cvss: None,
            nodes: vec![node("<100", Place::Any), node("<120", Place::Elsewhere)],
        };
        let mut db = Db::new();
        db.put(cve.clone(), Replace::Always);
        let pkg = |v: &str| Package {
            name: format!("chrome-{v}"),
            pname: "chrome".into(),
            version: v.into(),
            patches: String::new(),
        };
        let count = |v: &str| scan(&db, &[pkg(v)]).map(|h| h.len());
        assert_eq!(
            count("110"),
            Ok(0),
            "only the branch of another system covers it"
        );
        assert_eq!(count("90"), Ok(1));
        assert_eq!(scan_as_vulnix(&db, &[pkg("110")]).map(|h| h.len()), Ok(1));
        let is = |p: &str| p == "chrome";
        assert_eq!(affects(&cve, &is, "110"), Ok(false));
        assert_eq!(affects(&cve, &is, "90"), Ok(true));
        let unclear = Cve {
            nodes: vec![node("<100", Place::Unclear)],
            ..cve.clone()
        };
        assert_eq!(
            affects(&unclear, &is, "90"),
            Ok(false),
            "a condition proves nothing"
        );
        let mut udb = Db::new();
        udb.put(unclear.clone(), Replace::Always);
        assert_eq!(
            scan(&udb, &[pkg("90")]).map(|h| h.len()),
            Ok(1),
            "an unclear condition keeps the lead"
        );
        assert_eq!(
            unclear.nodes.first().map(node_text).as_deref(),
            Some("chrome before 100, under conditions")
        );
        // The place survives the copy; a row without one (written before
        // places were kept) is a damaged copy, never "any".
        let back = Db::load(&db.save(&Value::from("h"))).map(|(_, d)| d.get("CVE-2026-2").cloned());
        assert_eq!(back, Ok(Some(cve)));
        assert!(Db::load(b"\"h\"\n[\"CVE-1\",\"\",null,[[\"p\",\"<\",\"<2\"]]]\n").is_err());
        assert!(Db::load(b"\"h\"\n[\"CVE-1\",\"\",null,[[\"p\",\"any\"]]]\n").is_err());
    }
}
