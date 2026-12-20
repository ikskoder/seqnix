//! A `.drv` file and the package vulnix makes of it.
//!
//! vulnix reads a derivation by handing the file to Python's `eval` (a
//! `.drv` happens to be a Python expression). Here it is parsed: the
//! `Derive(...)` term Nix writes, strings with the five escapes Nix writes
//! (`\"`, `\\`, `\n`, `\r`, `\t`). Anything else, which Nix never writes, is
//! refused where Python might still have read it (another escape, more or
//! fewer than seven arguments, Python syntax such as single quotes).

use crate::Error;
use crate::json::{self, Value};

/// A term of the file: what `Derive(...)` is built from.
#[derive(Clone, Debug, PartialEq)]
enum Term {
    Str(String),
    List(Vec<Term>),
    Tuple(Vec<Term>),
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

fn bad() -> Error {
    Error("a derivation file is not in the format Nix writes".into())
}

impl Reader<'_> {
    fn ws(&mut self) {
        while self.b.get(self.pos).is_some_and(u8::is_ascii_whitespace) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        self.ws();
        if self.b.get(self.pos) == Some(&c) {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn string(&mut self) -> Result<String, Error> {
        if !self.eat(b'"') {
            return Err(bad());
        }
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.pos).ok_or_else(bad)?;
            self.pos = self.pos.saturating_add(1);
            match c {
                b'"' => break,
                // A raw line break or NUL is a syntax error for Python.
                b'\n' | b'\r' | 0 => return Err(bad()),
                b'\\' => {
                    let e = *self.b.get(self.pos).ok_or_else(bad)?;
                    self.pos = self.pos.saturating_add(1);
                    out.push(match e {
                        b'"' => b'"',
                        b'\\' => b'\\',
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        _ => return Err(bad()),
                    });
                }
                _ => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| bad())
    }

    /// Terms separated by commas up to `close`.
    fn items(&mut self, close: u8, depth: usize) -> Result<Vec<Term>, Error> {
        let mut out = Vec::new();
        if self.eat(close) {
            return Ok(out);
        }
        loop {
            out.push(self.term(depth)?);
            if self.eat(close) {
                return Ok(out);
            }
            if !self.eat(b',') {
                return Err(bad());
            }
        }
    }

    fn term(&mut self, depth: usize) -> Result<Term, Error> {
        // Nix nests three deep; a deeper file is not one Nix wrote.
        let depth = depth.saturating_add(1);
        if depth > 8 {
            return Err(bad());
        }
        self.ws();
        match self.b.get(self.pos) {
            Some(b'"') => Ok(Term::Str(self.string()?)),
            Some(b'[') => {
                self.pos = self.pos.saturating_add(1);
                Ok(Term::List(self.items(b']', depth)?))
            }
            Some(b'(') => {
                self.pos = self.pos.saturating_add(1);
                Ok(Term::Tuple(self.items(b')', depth)?))
            }
            _ => Err(bad()),
        }
    }
}

/// What the scan reads of a derivation file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drv {
    /// The output paths it builds ("" for one whose path is not fixed in
    /// advance).
    pub outputs: Vec<String>,
    /// The environment, in file order (a name that appears twice keeps its
    /// last value, as Python's `dict()` does).
    pub env: Vec<(String, String)>,
}

/// The environment of a derivation file.
pub fn parse_env(text: &[u8]) -> Result<Vec<(String, String)>, Error> {
    parse_drv(text).map(|d| d.env)
}

/// A derivation file.
pub fn parse_drv(text: &[u8]) -> Result<Drv, Error> {
    // Python's `open(encoding="utf-8")` refuses other bytes.
    std::str::from_utf8(text).map_err(|_| bad())?;
    let mut r = Reader { b: text, pos: 0 };
    r.ws();
    if !text.get(r.pos..).is_some_and(|t| t.starts_with(b"Derive")) {
        return Err(bad());
    }
    r.pos = r.pos.saturating_add(6);
    if !r.eat(b'(') {
        return Err(bad());
    }
    let args = r.items(b')', 0)?;
    r.ws();
    if r.pos != text.len() {
        return Err(bad());
    }
    let [Term::List(outs), _, _, _, _, _, Term::List(env)] = args.as_slice() else {
        return Err(bad());
    };
    let mut outputs = Vec::new();
    for o in outs {
        match o {
            Term::Tuple(t) => match t.as_slice() {
                [Term::Str(_), Term::Str(path), ..] => outputs.push(path.clone()),
                _ => return Err(bad()),
            },
            _ => return Err(bad()),
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in env {
        let Term::Tuple(kv) = pair else {
            return Err(bad());
        };
        let [Term::Str(k), Term::Str(v)] = kv.as_slice() else {
            return Err(bad());
        };
        match out.iter_mut().find(|(name, _)| name == k) {
            Some(slot) => slot.1 = v.clone(),
            None => out.push((k.clone(), v.clone())),
        }
    }
    Ok(Drv { outputs, env: out })
}

/// A package as vulnix sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    /// The derivation's name, what the scan reports.
    pub name: String,
    pub pname: String,
    pub version: String,
    /// The `patches` text, which names the CVEs fixed by a patch.
    pub patches: String,
}

/// Names of files rather than packages.
const IGNORE_EXT: [&str; 11] = [
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.lz",
    ".tgz",
    ".zip",
    ".gem",
    ".patch",
    ".patch.gz",
    ".patch.xz",
    ".diff",
];

/// Nix's `parseDrvName` as vulnix writes it, `^(\S+?)-([0-9]\S*)$`: the
/// name is cut at the first `-` followed by a digit. `$` also matches
/// before a final line break, as in Python.
///
/// `\S` is checked for ASCII space only: a derivation name holds no other
/// characters (Nix allows letters, digits and `+-._?=`).
pub fn split_name(fullname: &str) -> (String, Option<String>) {
    let full = fullname.strip_suffix(".drv").unwrap_or(fullname);
    let core = full.strip_suffix('\n').unwrap_or(full);
    let spaced = core
        .bytes()
        .any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c));
    if !spaced {
        let bytes = core.as_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if i >= 1
                && *b == b'-'
                && bytes
                    .get(i.saturating_add(1))
                    .is_some_and(u8::is_ascii_digit)
                && let (Some(p), Some(v)) = (core.get(..i), core.get(i.saturating_add(1)..))
            {
                return (p.to_string(), Some(v.to_string()));
            }
        }
    }
    (full.to_string(), None)
}

/// Read ordinary and structured derivations. Ok(None) for non-packages.
pub fn package(env: &[(String, String)]) -> Result<Option<Package>, Error> {
    read_package(env, true)
}

/// The original treatment of structured attributes for comparison tests.
pub fn package_as_vulnix(env: &[(String, String)]) -> Result<Option<Package>, Error> {
    read_package(env, false)
}

fn read_package(
    env: &[(String, String)],
    structured_attrs: bool,
) -> Result<Option<Package>, Error> {
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let structured = get("__json")
        .filter(|_| structured_attrs || get("name").is_none_or(str::is_empty))
        .map(|s| json::parse(s.as_bytes()).map_err(|_| bad()))
        .transpose()?;
    let attr = |k: &str| {
        structured
            .as_ref()
            .filter(|_| structured_attrs || k == "name")?
            .get(k)
    };
    let text = |k: &str| {
        get(k)
            .filter(|s| !s.is_empty())
            .or_else(|| attr(k)?.as_str())
    };
    let name = text("name").ok_or_else(bad)?.to_string();
    if IGNORE_EXT.iter().any(|e| name.ends_with(e)) {
        return Ok(None);
    }
    let (pname, version) = split_name(&name);
    let version = match version {
        Some(v) => v,
        None => text("version").unwrap_or_default().to_string(),
    };
    if version.is_empty() {
        return Ok(None);
    }
    Ok(Some(Package {
        name,
        pname,
        version,
        patches: text("patches").map(str::to_string).unwrap_or_else(|| {
            attr("patches")
                .and_then(Value::as_array)
                .unwrap_or_default()
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        }),
    }))
}

/// The CVEs a package's patches name (`CVE-\d{4}-\d+`, any case, in upper
/// case), as vulnix guesses them. ASCII digits only: patch names are store
/// paths.
pub fn patched_cves(patches: &str) -> Vec<String> {
    let b = patches.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(rest) = b.get(i..) {
        if rest.len() < 4 {
            break;
        }
        let digits = |from: usize| {
            b.get(from..)
                .unwrap_or_default()
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count()
        };
        let head = rest.get(..4).unwrap_or_default();
        if head.eq_ignore_ascii_case(b"cve-") {
            let y = i.saturating_add(4);
            let yd = digits(y);
            let dash = y.saturating_add(4);
            if yd >= 4 && b.get(dash) == Some(&b'-') {
                let n = digits(dash.saturating_add(1));
                if n >= 1 {
                    let end = dash.saturating_add(1).saturating_add(n);
                    if let Some(m) = patches.get(i..end) {
                        out.push(m.to_ascii_uppercase());
                    }
                    i = end;
                    continue;
                }
            }
        }
        i = i.saturating_add(1);
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            split_name("hello-2.12.1"),
            ("hello".into(), Some("2.12.1".into()))
        );
        assert_eq!(
            split_name("a-b-1-2.drv"),
            ("a-b".into(), Some("1-2".into()))
        );
        assert_eq!(split_name("-1"), ("-1".into(), None));
        assert_eq!(split_name("x--1"), ("x-".into(), Some("1".into())));
        assert_eq!(split_name("x-1\n"), ("x".into(), Some("1".into())));
        assert_eq!(split_name("x y-1"), ("x y-1".into(), None));
        assert_eq!(split_name("source"), ("source".into(), None));
    }

    #[test]
    fn files() {
        let d = br#"Derive([("out","/nix/store/a-x-1","","")],[],[],"x86_64-linux","/bin/sh",["-c","a\"b\\c\n"],[("name","x-1"),("patches","/nix/store/q-CVE-2024-0001.patch /nix/store/r-cve-2023-12345-fix.patch"),("name","x-2")])"#;
        let env = parse_env(d).unwrap_or_default();
        let p = package(&env).ok().flatten();
        assert_eq!(p.as_ref().map(|p| p.version.as_str()), Some("2"));
        assert_eq!(
            patched_cves(&p.map(|p| p.patches).unwrap_or_default()),
            vec!["CVE-2023-12345".to_string(), "CVE-2024-0001".to_string()]
        );
        assert!(parse_env(br#"Derive([],[],[],"","",[],[("a","\q")])"#).is_err());
        assert!(parse_env(br#"Derive([],[],[],"","",[],[])x"#).is_err());
        let structured = br#"Derive([],[],[],"","",[],[("__json","{\"name\":\"y-3\"}")])"#;
        let p = parse_env(structured)
            .ok()
            .and_then(|e| package(&e).ok().flatten());
        assert_eq!(p.map(|p| p.pname), Some("y".into()));
        let env = [("__json".into(), r#"{"name":"foo","version":"1.2","patches":["/nix/store/x-CVE-2026-0001.patch","other"]}"#.into())];
        let p = package(&env).ok().flatten();
        assert_eq!(p.as_ref().map(|p| p.version.as_str()), Some("1.2"));
        assert_eq!(
            p.map(|p| patched_cves(&p.patches)),
            Some(vec!["CVE-2026-0001".to_string()])
        );
        let skip = br#"Derive([],[],[],"","",[],[("name","src.tar.gz")])"#;
        assert_eq!(parse_env(skip).ok().map(|e| package(&e)), Some(Ok(None)));
        assert!(patched_cves("CVE-20245-1 cve-2024-").is_empty());
        assert_eq!(
            patched_cves("xCVE-2024-07y"),
            vec!["CVE-2024-07".to_string()]
        );
    }
}
