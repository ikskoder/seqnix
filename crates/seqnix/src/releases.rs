//! The package index of each release a check uses, one file per release in
//! `cache/index/`. A release never changes, so its file
//! is written once, when its index is downloaded, and read by everything
//! that names the release: the newest release of a channel (`index.rs`),
//! the release N days old (`delayed.rs`) and a pin (`pins.rs`) share one
//! copy, and nothing is downloaded twice. Which release plays which part is
//! said by the small `pkgindex.json` and `pins.json`; a file none of them
//! names any more is removed after the sync ([`Store::remove_unused`]).
//! Before, one JSON file held every copy (16 to 31 MB), was read whole at
//! every check, copied several times and written again for a time stamp.
//!
//! In memory a release is the text of its lines and their offsets, sorted
//! by attribute and looked up by binary search: about 60 bytes an
//! attribute, where a JSON object took about 170.
//!
//! A file that is missing or does not read as one this version writes
//! (another format, another release's name inside, lines out of order, a
//! line without its tab) is no copy: the release is downloaded again.

use crate::SourceError;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The first line of a file; a new layout gets a new number.
const HEADER: &str = "seqnix package index 1\n";
const SUFFIX: &str = ".idx";
/// The folder inside the cache.
pub const DIR: &str = "index";
/// Far more than a real release's file (150 000 attributes, about 8 MB).
const MAX_FILE: u64 = 128 << 20;
/// More attributes marked insecure than [`crate::index::MAX_INSECURE`] is
/// a file this version did not write.
const MAX_INSECURE: usize = crate::index::MAX_INSECURE;

/// (start of the attribute, its tab, end of the name) of one line.
type Row = (u32, u32, u32);

/// The attributes of a release and their store names.
#[derive(Debug, Default, PartialEq)]
pub struct Names {
    /// `attr\tname\n` lines, sorted by attribute, each attribute once.
    text: String,
    rows: Vec<Row>,
}

fn at(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

impl Names {
    /// From (attribute, store name) pairs in any order. Of an attribute
    /// given twice the later one counts, as in a JSON object. A pair with
    /// an empty part or a control character in it is dropped: no
    /// attribute or store name of nixpkgs has one, and the file's lines
    /// could not hold it. None when the text would pass 4 GB.
    pub fn from_pairs(mut pairs: Vec<(String, String)>) -> Option<Names> {
        let plain = |s: &str| !s.is_empty() && !s.chars().any(char::is_control);
        pairs.retain(|(a, n)| plain(a) && plain(n));
        // Stable: of equal attributes the later one stays last.
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut kept: Vec<(String, String)> = Vec::with_capacity(pairs.len());
        for p in pairs {
            match kept.last_mut() {
                Some(last) if last.0 == p.0 => *last = p,
                _ => kept.push(p),
            }
        }
        let size = kept.iter().fold(0usize, |s, (a, n)| {
            s.saturating_add(a.len())
                .saturating_add(n.len())
                .saturating_add(2)
        });
        let mut text = String::with_capacity(size);
        for (a, n) in &kept {
            text.push_str(a);
            text.push('\t');
            text.push_str(n);
            text.push('\n');
        }
        Names::from_text(text)
    }

    /// From the lines of a file; None when one does not read.
    fn from_text(text: String) -> Option<Names> {
        let mut rows = Vec::new();
        let mut pos = 0usize;
        let mut prev: Option<&str> = None;
        for line in text.split_inclusive('\n') {
            let body = line.strip_suffix('\n')?;
            let (attr, name) = body.split_once('\t')?;
            if attr.is_empty() || name.is_empty() || name.contains('\t') {
                return None;
            }
            if prev.is_some_and(|p| p >= attr) {
                return None;
            }
            prev = Some(attr);
            let start = u32::try_from(pos).ok()?;
            let tab = u32::try_from(pos.saturating_add(attr.len())).ok()?;
            let end = u32::try_from(pos.saturating_add(body.len())).ok()?;
            rows.push((start, tab, end));
            pos = pos.saturating_add(line.len());
        }
        Some(Names { text, rows })
    }

    fn attr_of(&self, (start, tab, _): Row) -> &str {
        self.text.get(at(start)..at(tab)).unwrap_or_default()
    }

    fn name_of(&self, (_, tab, end): Row) -> &str {
        self.text
            .get(at(tab).saturating_add(1)..at(end))
            .unwrap_or_default()
    }

    /// The store name of `attr`.
    pub fn get(&self, attr: &str) -> Option<&str> {
        let i = self
            .rows
            .binary_search_by(|r| self.attr_of(*r).cmp(attr))
            .ok()?;
        self.rows.get(i).map(|r| self.name_of(*r))
    }

    /// Every (attribute, store name), sorted by attribute.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.rows
            .iter()
            .map(|r| (self.attr_of(*r), self.name_of(*r)))
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// One release's index: its name, the attributes it marks insecure
/// (sorted) and its names.
#[derive(Debug, PartialEq)]
pub struct Release {
    pub name: String,
    pub insecure: Vec<String>,
    pub names: Names,
}

impl Release {
    /// The file: the header, `release\t<name>`, an `insecure\t<attr>` line
    /// each, `names`, then the names' lines.
    fn to_text(&self) -> String {
        let mut out = String::with_capacity(self.names.text.len().saturating_add(4096));
        out.push_str(HEADER);
        out.push_str("release\t");
        out.push_str(&self.name);
        out.push('\n');
        for a in &self.insecure {
            out.push_str("insecure\t");
            out.push_str(a);
            out.push('\n');
        }
        out.push_str("names\n");
        out.push_str(&self.names.text);
        out
    }

    /// A file's text as the release `name`; None when it is not one this
    /// version wrote for that release.
    fn from_text(name: &str, mut text: String) -> Option<Release> {
        let head_end = text.find("\nnames\n")?;
        let names = text.split_off(head_end.saturating_add("\nnames\n".len()));
        let mut lines = text.strip_prefix(HEADER)?.lines();
        if lines.next()?.strip_prefix("release\t")? != name {
            return None;
        }
        let mut insecure = Vec::new();
        for line in lines {
            if line == "names" {
                break;
            }
            let a = line.strip_prefix("insecure\t")?;
            if a.is_empty() || insecure.last().is_some_and(|p: &String| p.as_str() >= a) {
                return None;
            }
            insecure.push(a.to_string());
        }
        if insecure.len() > MAX_INSECURE {
            return None;
        }
        Some(Release {
            name: name.to_string(),
            insecure,
            names: Names::from_text(names)?,
        })
    }
}

/// A release name that may be a file name: `[A-Za-z0-9._+-]`, at most 80,
/// not starting with a dot. Every real release name is one
/// (`nixos-26.05.13936.ac588ef1c914`).
pub fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// The releases at hand: each file read at most once a run, when it is
/// first used. A sync reads the files it decides by ([`Store::load`]): the
/// newest release of each label at every check (a damaged one is
/// downloaded again in the same run), the release N days old and each pin
/// when the sync uses them (a file that does not read is downloaded
/// again). A release only named ([`Store::want`]) is read when the
/// matching first asks for it. About 10 MB in memory per release.
///
/// The release name is the key: it ends in the commit, and a channel's
/// index is made from that commit (the `-small` channel of a series names
/// its releases as the big one, for the same index).
pub struct Store {
    /// None: kept in memory only (unit tests).
    dir: Option<PathBuf>,
    /// Empty until read; None inside for a file that is missing or does
    /// not read.
    held: BTreeMap<String, OnceCell<Option<Release>>>,
    /// The first file that could not be written in this run.
    pub write_failed: Option<SourceError>,
}

impl Store {
    pub fn open(dir: PathBuf) -> Store {
        Store {
            dir: Some(dir),
            held: BTreeMap::new(),
            write_failed: None,
        }
    }

    pub fn in_memory() -> Store {
        Store {
            dir: None,
            held: BTreeMap::new(),
            write_failed: None,
        }
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        let dir = self.dir.as_ref()?;
        plain_name(name).then(|| dir.join(format!("{name}{SUFFIX}")))
    }

    fn read(&self, name: &str) -> Option<Release> {
        let bytes = crate::state::read_capped(&self.path(name)?, MAX_FILE).ok()?;
        Release::from_text(name, String::from_utf8(bytes).ok()?)
    }

    /// Makes the release known, to be read when first asked for.
    pub fn want(&mut self, name: &str) {
        if !self.held.contains_key(name) {
            self.held.insert(name.to_string(), OnceCell::new());
        }
    }

    /// Whether the release is at hand: its file is read now, once a run.
    pub fn load(&mut self, name: &str) -> bool {
        self.want(name);
        self.get(name).is_some()
    }

    /// A release known to the store, read on the first ask; None for one
    /// the store was never told of, or whose file is missing or does not
    /// read.
    pub fn get(&self, name: &str) -> Option<&Release> {
        self.held
            .get(name)?
            .get_or_init(|| self.read(name))
            .as_ref()
    }

    /// Err once a file could not be written in this run: nothing more is
    /// downloaded, since it could not be kept either.
    pub fn can_write(&self) -> Result<(), SourceError> {
        self.write_failed.clone().map_or(Ok(()), Err)
    }

    /// Writes the release's file (whole or not at all) and keeps it. A name
    /// that cannot be a file name is refused. A file that cannot be written
    /// is also kept in [`Store::write_failed`]: the caller ends the run, as
    /// for any cache file, or the release would be downloaded at every
    /// timer tick.
    pub fn put(&mut self, release: Release) -> Result<(), SourceError> {
        if !plain_name(&release.name) {
            return Err(SourceError(
                "the release has a name this tool does not keep".into(),
            ));
        }
        if let Some(p) = self.path(&release.name)
            && let Err(e) = crate::state::save_bytes(&p, release.to_text().as_bytes())
        {
            let e = SourceError(format!(
                "cannot write the package index of {}: {e}",
                release.name
            ));
            self.write_failed.get_or_insert_with(|| e.clone());
            return Err(e);
        }
        self.held
            .insert(release.name.clone(), OnceCell::from(Some(release)));
        Ok(())
    }

    /// Removes the files of releases not in `used`, and what a write that
    /// stopped half way left: only plain files this module names, never a
    /// link or a folder. What could not be removed is said.
    pub fn remove_unused(&mut self, used: &BTreeSet<String>) -> Vec<String> {
        self.held.retain(|k, _| used.contains(k));
        let Some(dir) = self.dir.as_ref() else {
            return Vec::new();
        };
        let mut failed = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return failed;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            // `<release>.idx`, or `<release>.idx.tmp.<pid>` (`save_bytes`).
            let release = name
                .strip_suffix(SUFFIX)
                .filter(|r| !used.contains(*r))
                .or_else(|| name.rsplit_once(".idx.tmp.").map(|(r, _)| r));
            let ours = release.is_some_and(plain_name);
            let plain_file = entry.file_type().is_ok_and(|t| t.is_file());
            if ours
                && plain_file
                && let Err(e) = std::fs::remove_file(entry.path())
            {
                failed.push(format!("{name}: {e}"));
            }
        }
        failed
    }
}

/// The folder of the store in the cache.
pub fn store_dir(cache: &Path) -> PathBuf {
    cache.join(DIR)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, n)| (a.to_string(), n.to_string()))
            .collect()
    }

    #[test]
    fn names_are_found_by_attribute() {
        let names = Names::from_pairs(pairs(&[
            ("zz", "zz-1"),
            ("foo", "foo-1.0"),
            ("bar", "bar-2"),
            ("foo", "foo-1.1"),
            ("", "empty-1"),
            ("ctl", "a\tb"),
            ("nl\n", "x-1"),
            ("noname", ""),
        ]));
        let names = names.unwrap_or_default();
        assert_eq!(names.get("foo"), Some("foo-1.1"), "the later one counts");
        assert_eq!(names.get("bar"), Some("bar-2"));
        assert_eq!(names.get("zz"), Some("zz-1"));
        assert_eq!(names.get("fo"), None);
        assert_eq!(names.get("ctl"), None);
        assert_eq!(names.get(""), None);
        assert_eq!(names.len(), 3);
        let all: Vec<(&str, &str)> = names.iter().collect();
        assert_eq!(
            all,
            vec![("bar", "bar-2"), ("foo", "foo-1.1"), ("zz", "zz-1")]
        );
    }

    #[test]
    fn a_file_reads_back_only_as_written() {
        let names = Names::from_pairs(pairs(&[("a", "a-1"), ("b.c", "c-2.0")])).unwrap_or_default();
        let r = Release {
            name: "nixos-26.05.1.abcdefabcdef".into(),
            insecure: vec!["a".into()],
            names,
        };
        let text = r.to_text();
        assert_eq!(
            Release::from_text("nixos-26.05.1.abcdefabcdef", text.clone()).as_ref(),
            Some(&r)
        );
        // Another release's file under this name is no copy.
        assert_eq!(
            Release::from_text("nixos-26.05.2.abcdefabcdef", text.clone()),
            None
        );
        let broken = [
            text.replace("seqnix package index 1", "seqnix package index 0"),
            text.replace("b.c\tc-2.0\n", "b.c c-2.0\n"),
            text.replace("b.c\tc-2.0\n", "b.c\tc-2.0"),
            text.replace("a\ta-1\n", "c\ta-1\n"),
            text.replace("names\n", ""),
            text.replace("insecure\ta\n", "insecure\t\n"),
            text.replace("insecure\ta\n", "insecure\tb\ninsecure\ta\n"),
            text.replace("insecure\ta\n", "unknown\ta\n"),
        ];
        for b in broken {
            assert_eq!(
                Release::from_text("nixos-26.05.1.abcdefabcdef", b.clone()),
                None,
                "{b:?}"
            );
        }
        // No names at all reads (a release of nothing is the caller's to judge).
        let empty = "seqnix package index 1\nrelease\tr\nnames\n".to_string();
        assert!(Release::from_text("r", empty).is_some_and(|r| r.names.is_empty()));
    }

    #[test]
    fn only_plain_release_names_are_file_names() {
        for good in [
            "nixos-26.05.13936.ac588ef1c914",
            "nixpkgs-26.11pre1.ab",
            "x+y_z",
        ] {
            assert!(plain_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a b",
            "a\u{e9}",
            &"x".repeat(81),
        ] {
            assert!(!plain_name(bad), "{bad}");
        }
    }

    #[test]
    fn files_go_when_unused_and_only_ours() -> std::io::Result<()> {
        let base = std::env::var_os("TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let cache = base.join(format!("seqnix-releases-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache);
        let mut store = Store::open(store_dir(&cache));
        for n in ["r1", "r2"] {
            let names = Names::from_pairs(pairs(&[("a", "a-1")])).unwrap_or_default();
            let put = store.put(Release {
                name: n.into(),
                insecure: Vec::new(),
                names,
            });
            assert_eq!(put, Ok(()));
        }
        let dir = store_dir(&cache);
        std::fs::write(dir.join("r9.idx.tmp.123"), "half")?;
        std::fs::write(dir.join("notes.txt"), "not ours")?;
        std::os::unix::fs::symlink(dir.join("r1.idx"), dir.join("r3.idx"))?;
        let used: BTreeSet<String> = ["r1".to_string()].into();
        assert!(store.remove_unused(&used).is_empty());
        let mut left: Vec<String> = std::fs::read_dir(&dir)?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["notes.txt", "r1.idx", "r3.idx"]);
        // Read back from the file by a store of the next run.
        let mut next = Store::open(store_dir(&cache));
        assert!(next.load("r1"));
        assert!(!next.load("r2"));
        assert_eq!(next.get("r1").and_then(|r| r.names.get("a")), Some("a-1"));
        let _ = std::fs::remove_dir_all(&cache);
        Ok(())
    }
}
