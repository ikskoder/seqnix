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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub product: String,
    pub spec: Spec,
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
fn parse_matches(cpe_match: &Value, nodes: &mut Vec<Node>) -> Result<Option<()>, Error> {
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
        });
    }
    Ok(Some(()))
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
            for node in py_items(list)? {
                let node = obj(node)?;
                let Some(m) = node.get("cpeMatch") else {
                    continue;
                };
                if parse_matches(m, &mut nodes)?.is_none() {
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
                    let mut row = vec![Value::from(n.product.as_str())];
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
                let (Some(Some(product)), Some(Some(kind))) = (texts.next(), texts.next()) else {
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
                nodes.push(Node { product, spec });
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

/// `Vulnerability.match`: does any node for `product` cover `version`.
fn covers(cve: &Cve, product: &str, version: &str) -> Result<bool, Error> {
    for n in &cve.nodes {
        if n.product != product {
            continue;
        }
        match &n.spec {
            Spec::Exact(v) => {
                if v == version {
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
/// - A range covers only with an upper bound ("<" or "<="): "from X on"
///   alone would stay true after every update. And only a version that
///   reads as a release number ([`release_like`]).
///
/// A record that does not cover a version says nothing about it.
pub fn affects(cve: &Cve, is_product: &dyn Fn(&str) -> bool, version: &str) -> Result<bool, Error> {
    for n in &cve.nodes {
        if !is_product(&n.product) {
            continue;
        }
        match &n.spec {
            Spec::Exact(v) => {
                if v == version {
                    return Ok(true);
                }
                if let Some((base, update)) = v.rsplit_once('-')
                    && update.starts_with(|c: char| c.is_ascii_alphabetic())
                    && version.strip_prefix(base) == Some(update)
                {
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
/// from 3.4.0 before 3.4.8", "openssh 10.6-p1".
pub fn node_text(n: &Node) -> String {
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
    fn affected(&self, product: &str, version: &str) -> Result<Vec<&'a str>, Error> {
        let mut out = Vec::new();
        for c in self
            .by_product
            .get(product)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            if covers(c, product, version)? {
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

/// `Derive.check`: the first name variant with a CVE not named in the
/// patches gives the CVEs.
fn check(index: &Index, p: &Package) -> Result<Vec<String>, Error> {
    let patched: HashSet<String> = patched_cves(&p.patches).into_iter().collect();
    for cand in candidates(&p.pname) {
        let mut found: Vec<String> = index
            .affected(&cand, &p.version)?
            .into_iter()
            .filter(|id| !patched.contains(*id))
            .map(str::to_string)
            .collect();
        if !found.is_empty() {
            found.sort();
            found.dedup();
            return Ok(found);
        }
    }
    Ok(Vec::new())
}

/// vulnix's scan of a set of packages: a package counts once per name and
/// patches (vulnix keeps them in a set), the hits sorted by name and
/// version as vulnix prints them (ties, which vulnix leaves in an order
/// that changes between runs, by name and patches).
pub fn scan(db: &Db, packages: &[Package]) -> Result<Vec<Hit>, Error> {
    let index = Index::new(db);
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    let mut hits: Vec<(Hit, &str)> = Vec::new();
    for p in packages {
        if !seen.insert((p.name.as_str(), p.patches.as_str())) {
            continue;
        }
        let cves = check(&index, p)?;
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
}
