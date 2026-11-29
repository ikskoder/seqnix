//! JSON, read and written by code of this project (README: "Why it uses no
//! code from other projects").
//!
//! It reads what Python's `json` reads, so nvdscan reads the NVD as vulnix
//! does (it lives in this crate for that reason; seqnix re-exports it),
//! with four deliberate differences. For the NVD they mean that a feed
//! holding one of the first three fails where vulnix would read it. The
//! comparison with Python's `json` (tests/port/jdiff_gen.py, `just
//! port-json`) applies these to Python's answers and then expects no
//! difference at all:
//!
//! - `NaN`, `Infinity`, `-Infinity` and numbers too large for a float are
//!   refused. Python accepts them and would then write files that are not
//!   JSON.
//! - Nesting deeper than [`MAX_DEPTH`] is refused, so a crafted file cannot
//!   exhaust the stack. Python stops near 1000 with a `RecursionError`.
//! - A downloaded document ([`parse_lossy`], [`parse_at`],
//!   [`parse_at_lossy`]) of more than [`MAX_VALUES`] values is refused. A
//!   value takes 72 bytes here and as little as 2 in the file (`0,`), so
//!   the byte limits of the downloads alone let 8 MB grow into gigabytes.
//!   Python has no such limit. The tool's own files ([`parse`]) have none
//!   either: the tracker copy gathers thousands of downloaded pages.
//! - A `\u` escape of a lone surrogate becomes U+FFFD. Python keeps the lone
//!   surrogate, which no Rust string can hold. One odd character costs that
//!   character, never the document.
//!
//! An integer of more than 4300 digits is refused, as Python refuses it.
//! seqnix reads network feeds through [`parse_lossy`], which replaces bytes
//! that are not UTF-8 with U+FFFD, and its own files through
//! [`parse`], which refuses them, as Python's strict `open` does; the NVD
//! is read strictly, as vulnix decodes it.
//!
//! As in Python, a key that appears twice keeps the value of the last one at
//! the place of the first. Errors carry a kind and a byte offset, never text
//! of the document: feed text is written by strangers.

use std::collections::HashMap;
use std::fmt;

/// The deepest nesting of arrays and objects that is read.
pub const MAX_DEPTH: usize = 128;

/// The most values a downloaded document may hold: the largest real one,
/// the NVD record CVE-2021-3942, has about 55 000 (the KEV catalogue about
/// 25 000, a tracker page or a package index entry far fewer). At the limit reading takes about 80 MB (measured with
/// a million `0,`).
pub const MAX_VALUES: usize = 1_000_000;

/// Python's `sys.get_int_max_str_digits()` default.
const PY_INT_MAX_DIGITS: usize = 4300;

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(Map),
}

/// A number as Python holds it: an integer of any size, or a finite float.
#[derive(Clone, Debug, PartialEq)]
pub struct Number(Num);

#[derive(Clone, Debug, PartialEq)]
enum Num {
    Int(i64),
    /// Digits of an integer outside i64, with its sign, as written.
    BigInt(String),
    /// Always finite.
    Float(f64),
}

impl Number {
    pub fn from_i64(n: i64) -> Self {
        Number(Num::Int(n))
    }

    /// None for NaN and the infinities, which JSON cannot hold.
    pub fn from_f64(x: f64) -> Option<Self> {
        x.is_finite().then_some(Number(Num::Float(x)))
    }

    /// Python's `int`: written without a fraction or exponent.
    pub fn is_int(&self) -> bool {
        !matches!(self.0, Num::Float(_))
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self.0 {
            Num::Int(n) => Some(n),
            _ => None,
        }
    }

    /// The value as a float, as Python's `float()` gives it. None for an
    /// integer too large for one (Python raises there).
    pub fn as_f64(&self) -> Option<f64> {
        let x = match &self.0 {
            Num::Int(n) => n.to_string().parse::<f64>().ok()?,
            Num::BigInt(s) => s.parse::<f64>().ok()?,
            Num::Float(x) => *x,
        };
        x.is_finite().then_some(x)
    }

    /// How Python's `json.dumps` writes it.
    pub fn to_json(&self) -> String {
        match &self.0 {
            Num::Int(n) => n.to_string(),
            Num::BigInt(s) => s.clone(),
            Num::Float(x) => py_float(*x),
        }
    }
}

/// An object: keys in the order they first appeared.
#[derive(Clone, Debug, Default)]
pub struct Map {
    entries: Vec<(String, Value)>,
    /// Built once the object is large, so that a feed with many keys cannot
    /// make reading it quadratic.
    index: Option<Box<Index>>,
}

/// Where each key of a large object is, by a keyed hash of the key: the
/// keys themselves are not copied (a copy of every key of a channel index
/// was a quarter of the memory of a check). A key whose hash another key
/// already holds goes to `extra`, searched one by one; with a 64-bit hash
/// under a random key that list stays empty.
#[derive(Clone, Debug)]
struct Index {
    state: std::collections::hash_map::RandomState,
    slots: HashMap<u64, usize, std::hash::BuildHasherDefault<Identity>>,
    extra: Vec<usize>,
}

/// The hash of a u64 is the u64 itself: the keys are hashes already.
#[derive(Default)]
struct Identity(u64);

impl std::hash::Hasher for Identity {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*b);
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

impl Index {
    fn new() -> Self {
        Index {
            state: std::collections::hash_map::RandomState::new(),
            slots: HashMap::default(),
            extra: Vec::new(),
        }
    }

    fn hash(&self, key: &str) -> u64 {
        use std::hash::BuildHasher;
        self.state.hash_one(key)
    }

    fn find(&self, entries: &[(String, Value)], key: &str) -> Option<usize> {
        let is = |i: &usize| entries.get(*i).is_some_and(|(k, _)| k == key);
        if let Some(i) = self.slots.get(&self.hash(key)).filter(|i| is(i)) {
            return Some(*i);
        }
        self.extra.iter().find(|i| is(i)).copied()
    }

    /// Adds a key that is not there yet, at position `at`.
    fn add(&mut self, key: &str, at: usize) {
        let h = self.hash(key);
        match self.slots.entry(h) {
            std::collections::hash_map::Entry::Occupied(_) => self.extra.push(at),
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(at);
            }
        }
    }

    fn of(entries: &[(String, Value)]) -> Self {
        let mut index = Index::new();
        for (i, (k, _)) in entries.iter().enumerate() {
            index.add(k, i);
        }
        index
    }
}

const INDEX_FROM: usize = 16;

impl PartialEq for Map {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Map {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    fn position(&self, key: &str) -> Option<usize> {
        match &self.index {
            Some(index) => index.find(&self.entries, key),
            None => self.entries.iter().position(|(k, _)| k == key),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        let i = self.position(key)?;
        self.entries.get(i).map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        let i = self.position(key)?;
        self.entries.get_mut(i).map(|(_, v)| v)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.position(key).is_some()
    }

    /// Takes `key` out; the others keep their order.
    pub fn remove(&mut self, key: &str) -> Option<Value> {
        let i = self.position(key)?;
        if i >= self.entries.len() {
            return None;
        }
        let (_, v) = self.entries.remove(i);
        if self.index.is_some() {
            self.index = Some(Box::new(Index::of(&self.entries)));
        }
        Some(v)
    }

    pub fn values(&self) -> impl Iterator<Item = &Value> {
        self.entries.iter().map(|(_, v)| v)
    }

    /// Sets `key`. A key that is already there keeps its place.
    pub fn insert(&mut self, key: String, value: Value) {
        if let Some(slot) = self.position(&key).and_then(|i| self.entries.get_mut(i)) {
            slot.1 = value;
            return;
        }
        let at = self.entries.len();
        match &mut self.index {
            Some(index) => index.add(&key, at),
            None if at >= INDEX_FROM => {
                let mut index = Index::of(&self.entries);
                index.add(&key, at);
                self.index = Some(Box::new(index));
            }
            None => {}
        }
        self.entries.push((key, value));
    }
}

impl Value {
    /// The member `key` of an object; None for a missing key or a value
    /// that is not an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object()?.get(key)
    }

    pub fn as_object(&self) -> Option<&Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_number(&self) -> Option<&Number> {
        match self {
            Value::Number(n) => Some(n),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.as_number()?.as_i64()
    }

    /// An integer or a float as a float (Python's `isinstance(x, (int,
    /// float))` and `float(x)`); a bool is not a number here.
    pub fn as_f64(&self) -> Option<f64> {
        self.as_number()?.as_f64()
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// Python's truth value: null, false, zero and empty are false.
    pub fn truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_f64() != Some(0.0),
            Value::String(s) => !s.is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Object(m) => !m.is_empty(),
        }
    }

    /// Python's type name, for messages about a file of the wrong shape.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "NoneType",
            Value::Bool(_) => "bool",
            Value::Number(n) if n.is_int() => "int",
            Value::Number(_) => "float",
            Value::String(_) => "str",
            Value::Array(_) => "list",
            Value::Object(_) => "dict",
        }
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Value::Number(Number::from_i64(n))
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_string())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}

impl From<Vec<Value>> for Value {
    fn from(a: Vec<Value>) -> Self {
        Value::Array(a)
    }
}

impl From<Map> for Value {
    fn from(m: Map) -> Self {
        Value::Object(m)
    }
}

// ---------------------------------------------------------------- reading

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Not JSON at this point.
    Syntax,
    /// The input ended inside a value.
    CutShort,
    /// Nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// More than [`MAX_VALUES`] values in a downloaded document.
    TooMany,
    /// A number too large for a float.
    Number,
    /// A string that is not valid UTF-8.
    Encoding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    /// Byte offset in the input.
    pub offset: usize,
}

impl Error {
    /// What went wrong, in words for a reader without the file open.
    pub fn kind_text(&self) -> &'static str {
        match self.kind {
            ErrorKind::Syntax => "not valid JSON",
            ErrorKind::CutShort => "cut short",
            ErrorKind::TooDeep => "nested too deep",
            ErrorKind::TooMany => "too many values",
            ErrorKind::Number => "a number too large",
            ErrorKind::Encoding => "text that is not UTF-8",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.kind_text(), self.offset)
    }
}

impl std::error::Error for Error {}

/// A document from the network: bytes that are not UTF-8 become U+FFFD
/// first, as Python's `decode("utf-8", errors="replace")` does
/// (both replace each maximal invalid subsequence). Files of this tool's
/// own (settings, state, lock file) are read strictly with [`parse`].
pub fn parse_lossy(input: &[u8]) -> Result<Value, Error> {
    whole(String::from_utf8_lossy(input).as_bytes(), MAX_VALUES)
}

/// One whole document: a value with only whitespace around it.
pub fn parse(input: &[u8]) -> Result<Value, Error> {
    whole(input, usize::MAX)
}

fn whole(input: &[u8], left: usize) -> Result<Value, Error> {
    let mut p = Parser {
        b: input,
        pos: 0,
        lossy: false,
        left,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.pos < input.len() {
        return Err(p.err(ErrorKind::Syntax));
    }
    Ok(v)
}

/// One value that starts exactly at `pos` (no whitespace skipped), and the
/// offset after it: Python's `JSONDecoder.raw_decode`, for reading a large
/// file piece by piece. A number that reaches the end of `input` may go on
/// in the next piece, so a caller reading pieces treats an end equal to
/// `input.len()` as "need more".
pub fn parse_at(input: &[u8], pos: usize) -> Result<(Value, usize), Error> {
    let mut p = Parser {
        b: input,
        pos,
        lossy: false,
        left: MAX_VALUES,
    };
    let v = p.value(0)?;
    Ok((v, p.pos))
}

/// [`parse_at`] for text that came from the network: bytes in strings that
/// are not UTF-8 become U+FFFD, as Python's `errors="replace"`
/// stream gives them. Strings end at ASCII bytes, so a piece cut in the
/// middle of a character reads as cut short, not as a bad character.
pub fn parse_at_lossy(input: &[u8], pos: usize) -> Result<(Value, usize), Error> {
    let mut p = Parser {
        b: input,
        pos,
        lossy: true,
        left: MAX_VALUES,
    };
    let v = p.value(0)?;
    Ok((v, p.pos))
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
    /// Bytes in strings that are not UTF-8 become U+FFFD instead of an error.
    lossy: bool,
    /// How many more values may be read.
    left: usize,
}

impl Parser<'_> {
    fn err(&self, kind: ErrorKind) -> Error {
        Error {
            kind,
            offset: self.pos,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    /// The next byte, or the error for running out of input.
    fn next_byte(&self) -> Result<u8, Error> {
        self.peek().ok_or(self.err(ErrorKind::CutShort))
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.bump();
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        self.left = self
            .left
            .checked_sub(1)
            .ok_or(self.err(ErrorKind::TooMany))?;
        match self.next_byte()? {
            b'{' => self.object(self.deeper(depth)?),
            b'[' => self.array(self.deeper(depth)?),
            b'"' => self.string().map(Value::String),
            b't' => self.literal(b"true", Value::Bool(true)),
            b'f' => self.literal(b"false", Value::Bool(false)),
            b'n' => self.literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(self.err(ErrorKind::Syntax)),
        }
    }

    fn deeper(&self, depth: usize) -> Result<usize, Error> {
        match depth.checked_add(1) {
            Some(d) if d <= MAX_DEPTH => Ok(d),
            _ => Err(self.err(ErrorKind::TooDeep)),
        }
    }

    fn literal(&mut self, word: &[u8], v: Value) -> Result<Value, Error> {
        for want in word {
            if self.next_byte()? != *want {
                return Err(self.err(ErrorKind::Syntax));
            }
            self.bump();
        }
        Ok(v)
    }

    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        self.bump();
        let mut out = Vec::new();
        self.ws();
        if self.next_byte()? == b']' {
            self.bump();
            return Ok(Value::Array(out));
        }
        loop {
            out.push(self.value(depth)?);
            self.ws();
            match self.next_byte()? {
                b',' => {
                    self.bump();
                    self.ws();
                }
                b']' => {
                    self.bump();
                    return Ok(Value::Array(out));
                }
                _ => return Err(self.err(ErrorKind::Syntax)),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Error> {
        self.bump();
        let mut out = Map::new();
        self.ws();
        if self.next_byte()? == b'}' {
            self.bump();
            return Ok(Value::Object(out));
        }
        loop {
            if self.next_byte()? != b'"' {
                return Err(self.err(ErrorKind::Syntax));
            }
            let key = self.string()?;
            self.ws();
            if self.next_byte()? != b':' {
                return Err(self.err(ErrorKind::Syntax));
            }
            self.bump();
            self.ws();
            let v = self.value(depth)?;
            out.insert(key, v);
            self.ws();
            match self.next_byte()? {
                b',' => {
                    self.bump();
                    self.ws();
                }
                b'}' => {
                    self.bump();
                    return Ok(Value::Object(out));
                }
                _ => return Err(self.err(ErrorKind::Syntax)),
            }
        }
    }

    /// A string; `pos` is at its opening quote.
    fn string(&mut self) -> Result<String, Error> {
        self.bump();
        let mut out = String::new();
        loop {
            let start = self.pos;
            while matches!(self.peek(), Some(c) if c != b'"' && c != b'\\' && c >= 0x20) {
                self.bump();
            }
            // Runs end at ASCII bytes, so valid UTF-8 is never split here.
            let run = self.b.get(start..self.pos).unwrap_or_default();
            let c = self.next_byte()?;
            match std::str::from_utf8(run) {
                Ok(s) => out.push_str(s),
                Err(_) if self.lossy => out.push_str(&String::from_utf8_lossy(run)),
                Err(e) => {
                    return Err(Error {
                        kind: ErrorKind::Encoding,
                        offset: start.saturating_add(e.valid_up_to()),
                    });
                }
            }
            match c {
                b'"' => {
                    self.bump();
                    return Ok(out);
                }
                b'\\' => {
                    self.bump();
                    self.escape(&mut out)?;
                }
                // A raw control character (Python's strict mode).
                _ => return Err(self.err(ErrorKind::Syntax)),
            }
        }
    }

    /// After a backslash.
    fn escape(&mut self, out: &mut String) -> Result<(), Error> {
        let c = match self.next_byte()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                self.bump();
                let unit = self.hex4()?;
                out.push(self.unit(unit)?);
                return Ok(());
            }
            _ => return Err(self.err(ErrorKind::Syntax)),
        };
        self.bump();
        out.push(c);
        Ok(())
    }

    /// The character of a `\u` escape whose four digits were just read, with
    /// the low half of a surrogate pair if one follows.
    fn unit(&mut self, unit: u32) -> Result<char, Error> {
        const REPLACEMENT: char = '\u{fffd}';
        if (0xdc00..=0xdfff).contains(&unit) {
            return Ok(REPLACEMENT);
        }
        if !(0xd800..=0xdbff).contains(&unit) {
            return Ok(char::from_u32(unit).unwrap_or(REPLACEMENT));
        }
        // A high surrogate: joined with a following `\u` low surrogate, else
        // alone. As in Python, a following `\u` with bad digits is an error,
        // and one that is not a low surrogate is read again on its own.
        let back = self.pos;
        if self.peek() == Some(b'\\') && self.b.get(self.pos.saturating_add(1)) == Some(&b'u') {
            self.pos = self.pos.saturating_add(2);
            let low = self.hex4()?;
            if (0xdc00..=0xdfff).contains(&low) {
                let high_bits = unit.saturating_sub(0xd800) << 10;
                let low_bits = low.saturating_sub(0xdc00);
                let code = 0x10000u32
                    .saturating_add(high_bits)
                    .saturating_add(low_bits);
                return Ok(char::from_u32(code).unwrap_or(REPLACEMENT));
            }
            self.pos = back;
        }
        Ok(REPLACEMENT)
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let mut n = 0u32;
        for _ in 0..4 {
            let digit = char::from(self.next_byte()?)
                .to_digit(16)
                .ok_or(self.err(ErrorKind::Syntax))?;
            n = (n << 4) | digit;
            self.bump();
        }
        Ok(n)
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.bump();
        }
        self.pos.saturating_sub(start)
    }

    /// Python's `-?(0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`: a fraction or an
    /// exponent without digits is not taken, and what follows is then judged
    /// by the caller.
    fn number(&mut self) -> Result<Value, Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        match self.next_byte()? {
            b'0' => self.bump(),
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return Err(self.err(ErrorKind::Syntax)),
        }
        let mut float = false;
        if self.peek() == Some(b'.')
            && matches!(self.b.get(self.pos.saturating_add(1)), Some(b'0'..=b'9'))
        {
            self.bump();
            self.digits();
            float = true;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let back = self.pos;
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            if self.digits() == 0 {
                self.pos = back;
            } else {
                float = true;
            }
        }
        let text = self
            .b
            .get(start..self.pos)
            .and_then(|t| std::str::from_utf8(t).ok())
            .unwrap_or_default();
        let bad = Error {
            kind: ErrorKind::Number,
            offset: start,
        };
        let num = if float {
            let x = text.parse::<f64>().map_err(|_| bad)?;
            Number::from_f64(x).ok_or(bad)?
        } else {
            // Python 3.11 and later refuse to read an integer of more than
            // 4300 digits (a guard against slow conversion), so its json
            // refuses the document: so does this reader.
            if text.trim_start_matches('-').len() > PY_INT_MAX_DIGITS {
                return Err(bad);
            }
            match text.parse::<i64>() {
                Ok(n) => Number::from_i64(n),
                // Only digits with an optional sign get here: too large for
                // i64, kept as written, as Python keeps any integer.
                Err(_) => Number(Num::BigInt(text.to_string())),
            }
        };
        Ok(Value::Number(num))
    }
}

// ---------------------------------------------------------------- writing

/// How to write: the arguments of Python's `json.dumps` that the tool uses.
#[derive(Clone, Copy, Debug)]
pub struct Style {
    /// `ensure_ascii`: every character outside printable ASCII as `\uXXXX`.
    pub ascii: bool,
    /// The default separators `", "` and `": "`, else `","` and `":"`.
    pub spaced: bool,
    pub sort_keys: bool,
}

/// `separators=(",", ":"), ensure_ascii=False`: the state files and the
/// data block of the report.
pub const COMPACT: Style = Style {
    ascii: false,
    spaced: false,
    sort_keys: false,
};

/// `json.dumps(x)` with no arguments.
pub const PYTHON_DEFAULT: Style = Style {
    ascii: true,
    spaced: true,
    sort_keys: false,
};

pub fn dump(v: &Value, style: Style) -> String {
    let mut out = String::new();
    write_value(&mut out, v, style);
    out
}

fn write_value(out: &mut String, v: &Value, style: Style) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_json()),
        Value::String(s) => write_str(out, s, style.ascii),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(if style.spaced { ", " } else { "," });
                }
                write_value(out, item, style);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut members: Vec<(&str, &Value)> = m.iter().collect();
            if style.sort_keys {
                members.sort_by(|a, b| a.0.cmp(b.0));
            }
            out.push('{');
            for (i, (k, item)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(if style.spaced { ", " } else { "," });
                }
                write_str(out, k, style.ascii);
                out.push_str(if style.spaced { ": " } else { ":" });
                write_value(out, item, style);
            }
            out.push('}');
        }
    }
}

/// A string as Python writes it: lower-case hex, the short escapes for
/// `\b \f \n \r \t`, and with `ascii` everything outside `' '..='~'`
/// escaped, characters above U+FFFF as a surrogate pair.
pub fn write_str(out: &mut String, s: &str, ascii: bool) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 || (ascii && !(' '..='~').contains(&c)) => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python's `repr(float)`: the shortest digits that read back as the same
/// float, positional from 1e-4 up to below 1e16, else with an exponent of
/// at least two digits and a sign (`1e-05`, `1e+16`, `1.5e+300`).
pub fn py_float(x: f64) -> String {
    if x.is_nan() {
        return "NaN".to_string();
    }
    if x.is_infinite() {
        return if x > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    // Rust's `{:e}` without a precision gives the shortest round-trip
    // digits, as Python's repr does: "1.2345e2", "-1e-5", "0e0".
    let e = format!("{x:e}");
    let (sign, rest) = match e.strip_prefix('-') {
        Some(r) => ("-", r),
        None => ("", e.as_str()),
    };
    let Some((mant, exp)) = rest.split_once('e') else {
        return e;
    };
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let Some(point) = exp.parse::<i32>().ok().and_then(|n| n.checked_add(1)) else {
        return e;
    };
    let digits = even_tie(x, digits, point);
    let n = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    let zeros = |k: i32| "0".repeat(usize::try_from(k).unwrap_or(0));
    let body = if point <= -4 || point > 16 {
        let (first, more) = digits.split_at(1.min(digits.len()));
        let e10 = point.saturating_sub(1);
        let frac = if more.is_empty() {
            String::new()
        } else {
            format!(".{more}")
        };
        let esign = if e10 < 0 { '-' } else { '+' };
        format!("{first}{frac}e{esign}{:02}", e10.unsigned_abs())
    } else if point <= 0 {
        format!("0.{}{digits}", zeros(point.saturating_neg()))
    } else if point < n {
        let (int, frac) = digits.split_at(usize::try_from(point).unwrap_or(0));
        format!("{int}.{frac}")
    } else {
        format!("{digits}{}.0", zeros(point.saturating_sub(n)))
    };
    format!("{sign}{body}")
}

/// Python breaks a tie between the two shortest candidates (the exact value
/// of the float lies halfway between them) towards an even last digit, as
/// David Gay's algorithm does. Rust's shortest formatting does not always:
/// 573612175916764.25 is "...764.3" in Rust and "...764.2" in Python.
///
/// A tie means the float is exactly a decimal of `digits.len() + 1` digits
/// ending in 5, at most 18 digits. Its odd part is then below 2^53, so a
/// tie needs |x| from 1e-24 to 1e40, where the exact expansion has at most
/// about 175 significant digits. Outside that range, and when rounding to
/// one more digit does not end in 5, there is nothing to look at: a feed
/// full of crafted floats cannot make writing slow.
fn even_tie(x: f64, digits: String, point: i32) -> String {
    let x = x.abs();
    let n = digits.len();
    if !digits.ends_with(['1', '3', '5', '7', '9']) || !(1e-24..=1e40).contains(&x) || n >= 18 {
        return digits;
    }
    let near = format!("{x:.n$e}");
    if !near.split_once('e').is_some_and(|(m, _)| m.ends_with('5')) {
        return digits;
    }
    // The exact decimal value: in this range 200 digits hold all of it.
    let exact = format!("{x:.200e}");
    let Some((m, e)) = exact.split_once('e') else {
        return digits;
    };
    if e.parse::<i32>().ok().and_then(|k| k.checked_add(1)) != Some(point) {
        return digits;
    }
    let all: String = m.chars().filter(|c| *c != '.').collect();
    let all = all.trim_end_matches('0');
    let (Some(head), Some("5")) = (all.get(..n), all.get(n..)) else {
        return digits;
    };
    let other = if digits == head {
        // Rust rounded the tie down to an odd digit: the even one is one
        // up. Not for a 9 (it would carry), which a tie never ends in: the
        // lower of two tied candidates ending in 9 always has a shorter form.
        if digits.ends_with('9') {
            return digits;
        }
        let mut d = digits.clone().into_bytes();
        if let Some(last) = d.last_mut() {
            *last = last.saturating_add(1);
        }
        String::from_utf8(d).unwrap_or_default()
    } else {
        head.to_string()
    };
    let back = format!("0.{other}e{point}").parse::<f64>().ok();
    if other.len() == n && back == Some(x) {
        other
    } else {
        digits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_objects_find_every_key() {
        let mut m = Map::new();
        for i in 0..1000 {
            m.insert(format!("k{i}"), Value::from(i64::from(i)));
        }
        m.insert("k5".into(), Value::from(-5));
        assert_eq!(m.len(), 1000, "a key already there keeps its place");
        assert_eq!(m.iter().nth(5).map(|(k, _)| k), Some("k5"));
        assert_eq!(m.get("k5"), Some(&Value::from(-5)));
        assert!((0..1000).all(|i| m.contains_key(&format!("k{i}"))));
        assert!(!m.contains_key("k1000") && !m.contains_key(""));
        assert_eq!(m.remove("k10"), Some(Value::from(10)));
        assert!(m.get("k10").is_none() && m.get("k11") == Some(&Value::from(11)));
        // A key whose hash another key holds is found through `extra`.
        let entries: Vec<(String, Value)> =
            (0..20).map(|i| (format!("x{i}"), Value::Null)).collect();
        let mut index = Index::of(&entries);
        let h = index.hash("x7");
        index.slots.insert(h, 3);
        index.extra.push(7);
        assert_eq!(index.find(&entries, "x7"), Some(7));
        assert_eq!(index.find(&entries, "x3"), Some(3));
        assert_eq!(index.find(&entries, "y"), None);
    }

    fn p(s: &str) -> Result<Value, ErrorKind> {
        parse(s.as_bytes()).map_err(|e| e.kind)
    }
    fn canon(s: &str) -> String {
        match parse(s.as_bytes()) {
            Ok(v) => dump(
                &v,
                Style {
                    ascii: true,
                    spaced: false,
                    sort_keys: false,
                },
            ),
            Err(e) => format!("ERR {:?}", e.kind),
        }
    }

    #[test]
    fn values() {
        assert_eq!(
            canon(r#" {"a": [1, 2.5, -0, "x", true, false, null]} "#),
            r#"{"a":[1,2.5,0,"x",true,false,null]}"#
        );
        assert_eq!(
            canon("123456789012345678901234567890"),
            "123456789012345678901234567890"
        );
        assert_eq!(canon("1E2"), "100.0");
        assert_eq!(canon("-0.0"), "-0.0");
        assert_eq!(canon("1e-400"), "0.0");
        assert_eq!(canon(r#"{"a":1,"b":2,"a":3}"#), r#"{"a":3,"b":2}"#);
    }

    #[test]
    fn refused() {
        for (doc, kind) in [
            ("", ErrorKind::CutShort),
            ("[1,]", ErrorKind::Syntax),
            ("[1", ErrorKind::CutShort),
            ("01", ErrorKind::Syntax),
            ("1.", ErrorKind::Syntax),
            ("1e", ErrorKind::Syntax),
            ("NaN", ErrorKind::Syntax),
            ("-Infinity", ErrorKind::Syntax),
            ("1e400", ErrorKind::Number),
            ("\"a\u{1}\"", ErrorKind::Syntax),
            ("\u{feff}1", ErrorKind::Syntax),
            (r#""\x""#, ErrorKind::Syntax),
            (j(r#""%d800%12""#).as_str(), ErrorKind::Syntax),
            ("1 2", ErrorKind::Syntax),
        ] {
            assert_eq!(p(doc), Err(kind), "{doc:?}");
        }
        assert_eq!(
            parse(b"\"\xff\"").map_err(|e| e.kind),
            Err(ErrorKind::Encoding)
        );
    }

    #[test]
    fn depth() {
        let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(p(&ok).is_ok());
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert_eq!(p(&deep), Err(ErrorKind::TooDeep));
        // Far deeper than any stack would take, refused just the same.
        assert_eq!(p(&"[".repeat(1_000_000)), Err(ErrorKind::TooDeep));
    }

    #[test]
    fn too_many_values() {
        // The array itself is one value: MAX_VALUES in all, then one more.
        let doc = |n: usize| format!("[{}0]", "0,".repeat(n));
        let at_limit = doc(MAX_VALUES - 2);
        let over = doc(MAX_VALUES - 1);
        let kind = |r: Result<Value, Error>| r.map(|_| ()).map_err(|e| e.kind);
        assert_eq!(kind(parse_lossy(at_limit.as_bytes())), Ok(()));
        assert_eq!(kind(parse_lossy(over.as_bytes())), Err(ErrorKind::TooMany));
        let at = |r: Result<(Value, usize), Error>| r.map(|_| ()).map_err(|e| e.kind);
        assert_eq!(at(parse_at(over.as_bytes(), 0)), Err(ErrorKind::TooMany));
        assert_eq!(
            at(parse_at_lossy(over.as_bytes(), 0)),
            Err(ErrorKind::TooMany)
        );
        // Empty objects are values too.
        let objects = format!("[{}{{}}]", "{},".repeat(MAX_VALUES - 1));
        assert_eq!(
            kind(parse_lossy(objects.as_bytes())),
            Err(ErrorKind::TooMany)
        );
        // The tool's own files have no such limit.
        assert_eq!(kind(parse(over.as_bytes())), Ok(()));
    }

    /// `%` stands for a backslash and `u`: the JSON escapes are spelled out
    /// at run time, so no editor or tool can turn them into characters here.
    fn j(s: &str) -> String {
        s.replace('%', "\\u")
    }

    #[test]
    fn surrogates() {
        assert_eq!(canon(&j(r#""%d83d%de00""#)), j(r#""%d83d%de00""#));
        assert_eq!(p(&j(r#""%d83d%de00""#)), Ok(Value::from("\u{1f600}")));
        assert_eq!(canon(&j(r#""%d800""#)), j(r#""%fffd""#));
        assert_eq!(canon(&j(r#""%dc00%d800""#)), j(r#""%fffd%fffd""#));
        assert_eq!(canon(&j(r#""%d800%0041""#)), j(r#""%fffdA""#));
        assert_eq!(canon(&j(r#""%d800%d800%dc00""#)), j(r#""%fffd%d800%dc00""#));
    }

    #[test]
    fn writing() {
        let v = p(&j(r#"{"k": ["%00e9%0001", 1.5, {"z": null, "a": 1}]}"#)).unwrap_or(Value::Null);
        assert_eq!(
            dump(&v, COMPACT),
            j("{\"k\":[\"\u{e9}%0001\",1.5,{\"z\":null,\"a\":1}]}")
        );
        assert_eq!(
            dump(&v, PYTHON_DEFAULT),
            j(r#"{"k": ["%00e9%0001", 1.5, {"z": null, "a": 1}]}"#)
        );
        let sorted = Style {
            sort_keys: true,
            ..PYTHON_DEFAULT
        };
        assert_eq!(
            dump(&v, sorted),
            j(r#"{"k": ["%00e9%0001", 1.5, {"a": 1, "z": null}]}"#)
        );
    }

    // Values checked against CPython's repr.
    #[test]
    fn floats() {
        for (x, want) in [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e-4, "0.0001"),
            (1e-5, "1e-05"),
            (1.5e-7, "1.5e-07"),
            (1e15, "1000000000000000.0"),
            (9999999999999998.0, "9999999999999998.0"),
            (1e16, "1e+16"),
            (1.5e300, "1.5e+300"),
            (123.456, "123.456"),
            (5e-324, "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
            (0.97123, "0.97123"),
            (573_612_175_916_764.0 + 0.25, "573612175916764.2"),
            (573_612_175_916_764.0 + 0.75, "573612175916764.8"),
        ] {
            assert_eq!(py_float(x), want, "{x}");
        }
    }

    #[test]
    fn many_keys() {
        let mut m = Map::new();
        for i in 0..100i64 {
            m.insert(format!("k{}", i % 50), Value::from(i));
        }
        assert_eq!(m.len(), 50);
        assert_eq!(m.get("k3").and_then(Value::as_i64), Some(53));
        assert_eq!(m.iter().next().map(|(k, _)| k), Some("k0"));
        assert_eq!(m.remove("k1").and_then(|v| v.as_i64()), Some(51));
        assert_eq!(m.len(), 49);
        assert_eq!(m.get("k2").and_then(Value::as_i64), Some(52));
        assert!(m.get("k1").is_none() && m.remove("k1").is_none());
        m.insert("k1".into(), Value::from(7));
        assert_eq!(m.iter().last().map(|(k, _)| k), Some("k1"));
        assert_eq!(m.get("k49").and_then(Value::as_i64), Some(99));
    }

    #[test]
    fn pieces() {
        let buf = br#"{"a": 1} "b""#;
        assert_eq!(parse_at(buf, 0).map(|(_, end)| end), Ok(8));
        assert_eq!(parse_at(buf, 9).map(|(v, _)| v), Ok(Value::from("b")));
        assert_eq!(
            parse_at(br#"{"a": [1, "#, 0).map_err(|e| e.kind),
            Err(ErrorKind::CutShort)
        );
    }
}
