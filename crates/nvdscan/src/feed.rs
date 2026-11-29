//! One NVD 2.0 feed (`nvdcve-2.0-<year>.json`, unpacked), read piece by
//! piece: the largest is over half a gigabyte.
//!
//! vulnix reads the whole file with Python's `json.loads` and then walks
//! `vulnerabilities`. Here the top-level object is read key by key and the
//! `vulnerabilities` array element by element, each element reduced at
//! once; the answers are the same: the file must be one valid JSON
//! document, a key that appears twice counts with its last value, a record
//! that appears twice keeps its last value at the place of its first.

use crate::Error;
use crate::json::{ErrorKind, Value, parse_at};
use crate::nvd::{Cve, Reduced, reduce};
use std::collections::HashMap;

/// Where the unpacked feed comes from.
pub trait Pieces {
    /// The next piece, None at the end.
    fn next_piece(&mut self) -> Result<Option<Vec<u8>>, Error>;
}

/// Pieces of a buffer in memory.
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
    fn next_piece(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let end = self.at.saturating_add(self.size).min(self.data.len());
        let piece = self.data.get(self.at..end).unwrap_or_default().to_vec();
        self.at = end;
        Ok((!piece.is_empty()).then_some(piece))
    }
}

/// The largest single value read whole (a record, or another top-level
/// value). Real records are at most a few megabytes.
pub const MAX_VALUE: usize = 64 << 20;

fn damaged() -> Error {
    Error("an NVD feed is not valid JSON".into())
}

/// The feed being read: a window on the input.
struct Input<'a> {
    src: &'a mut dyn Pieces,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
}

impl Input<'_> {
    /// Adds input until the unread part has doubled (reading stays linear
    /// in the size of the feed). False at the end of the input.
    fn grow(&mut self) -> Result<bool, Error> {
        if self.done {
            return Ok(false);
        }
        self.buf.drain(..self.pos.min(self.buf.len()));
        self.pos = 0;
        let target = self
            .buf
            .len()
            .saturating_mul(2)
            .max(self.buf.len().saturating_add(1));
        let mut grew = false;
        while self.buf.len() < target {
            match self.src.next_piece()? {
                Some(p) => {
                    self.buf.extend_from_slice(&p);
                    grew = true;
                }
                None => {
                    self.done = true;
                    break;
                }
            }
        }
        Ok(grew)
    }

    /// The next byte after JSON whitespace, None at the end of the input.
    fn peek(&mut self) -> Result<Option<u8>, Error> {
        loop {
            while self
                .buf
                .get(self.pos)
                .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            {
                self.pos = self.pos.saturating_add(1);
            }
            if let Some(b) = self.buf.get(self.pos) {
                return Ok(Some(*b));
            }
            if !self.grow()? {
                return Ok(None);
            }
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), Error> {
        if self.peek()? == Some(c) {
            self.pos = self.pos.saturating_add(1);
            Ok(())
        } else {
            Err(damaged())
        }
    }

    /// One whole value at the current place. A value that ends near the
    /// end of what was read may go on: the parser stops a number cut after
    /// `1.5` at `1.5e` as if it were complete. So more is read first unless
    /// the input has ended.
    fn value(&mut self) -> Result<Value, Error> {
        if self.peek()?.is_none() {
            return Err(damaged());
        }
        loop {
            match parse_at(&self.buf, self.pos) {
                Ok((v, end)) if self.done || end.saturating_add(16) < self.buf.len() => {
                    self.pos = end;
                    return Ok(v);
                }
                Ok(_) => {}
                Err(e) if e.kind == ErrorKind::TooMany => {
                    return Err(Error(
                        "an NVD feed has a record with more values than this tool reads".into(),
                    ));
                }
                // A number cut after its `.` or `e` reads as a syntax error at
                // the end, not as cut short.
                Err(e)
                    if !self.done
                        && (e.kind == ErrorKind::CutShort
                            || e.offset.saturating_add(16) >= self.buf.len()) => {}
                Err(_) => return Err(damaged()),
            }
            if self.buf.len().saturating_sub(self.pos) > MAX_VALUE {
                return Err(Error(format!(
                    "an NVD feed has a record larger than {} MB",
                    MAX_VALUE >> 20
                )));
            }
            self.grow()?;
        }
    }
}

/// The records of one feed, in the order vulnix's dict keeps them.
#[derive(Clone, Debug, Default)]
pub struct Feed {
    pub cves: Vec<Cve>,
    /// Records vulnix's parser skips (a `ValueError`): an earlier record
    /// with the same id stays, as in vulnix.
    pub skipped: usize,
    /// Ids of records that could not be read ("" when the id is not text).
    /// vulnix fails on such a record; here only the record is lost, and
    /// the caller decides what that costs. A later readable record with
    /// the same id replaces it.
    pub unreadable: Vec<String>,
    /// The elements of `vulnerabilities`, all of them.
    pub elements: usize,
    /// The feed's `totalResults`, when it is an integer.
    pub total: Option<i64>,
}

enum Entry {
    Read(Cve),
    Unreadable(String),
}

/// The records of one `vulnerabilities` value as they are read.
#[derive(Default)]
struct Records {
    entries: Vec<Entry>,
    at: HashMap<String, usize>,
    skipped: usize,
    elements: usize,
}

impl Records {
    fn set(&mut self, id: String, e: Entry) {
        match self.at.get(&id).and_then(|i| self.entries.get_mut(*i)) {
            Some(slot) => *slot = e,
            None => {
                self.at.insert(id, self.entries.len());
                self.entries.push(e);
            }
        }
    }

    fn take(&mut self, element: &Value) {
        self.elements = self.elements.saturating_add(1);
        match reduce(element) {
            Ok(Reduced::Keep(c)) => self.set(c.id.clone(), Entry::Read(c)),
            Ok(Reduced::Skip) => self.skipped = self.skipped.saturating_add(1),
            Err(_) => {
                let id = element
                    .get("cve")
                    .and_then(|c| c.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if id.is_empty() {
                    // Nothing to replace: kept apart.
                    self.entries.push(Entry::Unreadable(id));
                } else {
                    self.set(id.clone(), Entry::Unreadable(id));
                }
            }
        }
    }

    fn feed(self, total: Option<i64>) -> Feed {
        let mut feed = Feed {
            skipped: self.skipped,
            elements: self.elements,
            total,
            ..Feed::default()
        };
        for e in self.entries {
            match e {
                Entry::Read(c) => feed.cves.push(c),
                Entry::Unreadable(id) => feed.unreadable.push(id),
            }
        }
        feed
    }
}

/// What one `vulnerabilities` value amounts to: records, or the failure
/// vulnix would meet walking it.
type Walk = Result<Records, Error>;

/// The `vulnerabilities` array, element by element.
fn walk_array(input: &mut Input) -> Result<Walk, Error> {
    input.expect(b'[')?;
    let mut records = Records::default();
    if input.peek()? == Some(b']') {
        input.pos = input.pos.saturating_add(1);
        return Ok(Ok(records));
    }
    loop {
        let element = input.value()?;
        records.take(&element);
        match input.peek()? {
            Some(b',') => input.pos = input.pos.saturating_add(1),
            Some(b']') => {
                input.pos = input.pos.saturating_add(1);
                break;
            }
            _ => return Err(damaged()),
        }
    }
    Ok(Ok(records))
}

/// A `vulnerabilities` value that is not an array: an empty object or
/// text holds no records, anything else is a feed in another format.
fn walk_other(v: &Value) -> Walk {
    match v {
        Value::String(s) if s.is_empty() => Ok(Records::default()),
        Value::Object(m) if m.is_empty() => Ok(Records::default()),
        _ => Err(Error(
            "an NVD feed is in a format this tool could not read".into(),
        )),
    }
}

/// Reads one unpacked feed.
pub fn read_feed(src: &mut dyn Pieces) -> Result<Feed, Error> {
    let mut input = Input {
        src,
        buf: Vec::new(),
        pos: 0,
        done: false,
    };
    // Python decodes the whole file as UTF-8 first; a JSON document holds
    // other bytes only inside strings, and the parser refuses those there.
    let mut last: Option<Walk> = None;
    let mut total: Option<i64> = None;
    match input.peek()? {
        Some(b'{') => input.pos = input.pos.saturating_add(1),
        // Some other document: vulnix fails on `raw["vulnerabilities"]`,
        // after reading it whole.
        Some(_) => {
            input.value()?;
            if input.peek()?.is_some() {
                return Err(damaged());
            }
            return Err(Error("an NVD feed has no records section".into()));
        }
        None => return Err(damaged()),
    }
    if input.peek()? == Some(b'}') {
        input.pos = input.pos.saturating_add(1);
    } else {
        loop {
            if input.peek()? != Some(b'"') {
                return Err(damaged());
            }
            let key = input.value()?;
            input.expect(b':')?;
            if key.as_str() == Some("totalResults") {
                total = input.value()?.as_number().and_then(|n| n.as_i64());
            } else if key.as_str() == Some("vulnerabilities") {
                last = Some(if input.peek()? == Some(b'[') {
                    walk_array(&mut input)?
                } else {
                    let v = input.value()?;
                    walk_other(&v)
                });
            } else {
                input.value()?;
            }
            match input.peek()? {
                Some(b',') => input.pos = input.pos.saturating_add(1),
                Some(b'}') => {
                    input.pos = input.pos.saturating_add(1);
                    break;
                }
                _ => return Err(damaged()),
            }
        }
    }
    if input.peek()?.is_some() {
        return Err(damaged());
    }
    match last {
        Some(Ok(records)) => Ok(records.feed(total)),
        Some(Err(e)) => Err(e),
        None => Err(Error("an NVD feed has no records section".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(doc: &str, size: usize) -> Result<Feed, Error> {
        read_feed(&mut InMemory::new(doc.as_bytes().to_vec(), size))
    }

    #[test]
    fn feeds() {
        let doc = r#"{ "format" : "NVD_CVE", "vulnerabilities" : [ {"cve":{"id":"A"}}, {"cve":{"id":"B","metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":"x"}}]}}}, {"cve":{"id":"A","lastModified":"2"}} ], "n": 12 }"#;
        for size in [1, 2, 7, 100, 1000] {
            let f = read(doc, size);
            let ids: Vec<(String, String)> = f
                .as_ref()
                .map(|f| {
                    f.cves
                        .iter()
                        .map(|c| (c.id.clone(), c.modified.clone()))
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(
                ids,
                vec![("A".to_string(), "2".to_string())],
                "piece size {size}"
            );
            assert_eq!(f.map(|f| f.skipped).ok(), Some(1));
        }
        // The last key counts, also over a failing earlier value.
        let twice = r#"{"vulnerabilities":{"a":1},"vulnerabilities":[]}"#;
        assert!(read(twice, 3).is_ok_and(|f| f.cves.is_empty()));
        assert!(read(r#"{"vulnerabilities":[]} x"#, 4).is_err());
        assert!(read(r#"{"vulnerabilities":[] "#, 4).is_err());
        assert!(read(r#"{"other":1}"#, 4).is_err());
        assert!(read(r#"[]"#, 4).is_err());
        assert!(read(r#"{"vulnerabilities":{}}"#, 4).is_ok());
        assert!(read(r#"{"vulnerabilities":{"a":1}}"#, 4).is_err());
        // An unreadable record costs that record, and replaces an earlier
        // one with its id.
        let bad = r#"{"totalResults":3,"vulnerabilities":[{"cve":{"id":"A"}},{"cve":{}},{"cve":{"id":"A","metrics":{"cvssMetricV31":[]}}}]}"#;
        let f = read(bad, 4);
        assert!(
            f.as_ref()
                .is_ok_and(|f| f.cves.is_empty() && f.unreadable == ["A", ""])
        );
        assert!(f.is_ok_and(|f| f.total == Some(3) && f.elements == 3));
        assert!(read("{\"vulnerabilities\":[],\"x\":12}", 1).is_ok());
        // Numbers cut after `.`, `e` and `e-` by the piece boundary.
        let scores = r#"{"vulnerabilities":[{"cve":{"id":"A","metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":7.25e-0}}]}}}]}"#;
        for size in 1..scores.len() {
            assert!(
                read(scores, size).is_ok_and(|f| f.cves.len() == 1),
                "piece size {size}"
            );
        }
    }
}
