//! The wording of a tracker record: does it say that the release itself was
//! compromised (the xz backdoor of 2024), as opposed to "a malicious server
//! could ...", which is in every other record.
//!
//! Two local patterns, both measured with the first version on real data.
//! A hit of the narrow one (`MAL_RE`) alone is never a yes: without a
//! classifier (or without its answer about this very text) it is "not
//! confirmed", high at most (the owner's rule: on the
//! calibration set it found 5 of 11 real compromised releases and fires on
//! ordinary sentences such as "allows an attacker to install a backdoor").
//! The wide one (`WIDE_RE`) is one word wide and only picks the texts a
//! classifier is asked about. Both are case-insensitive searches for plain
//! phrases, done here as a search on the text folded to ASCII lower case
//! the way Python's `re.IGNORECASE` folds it.

use crate::SourceError;
use crate::hash::{hex, sha256};
use crate::json::{Map, Value};
use std::sync::OnceLock;

/// An answer at or below this is a confident "no". Measured on a real
/// 90-day tracker copy (1020 issues, 2240 texts) plus the published texts of
/// 18 CVEs, 11 of them real compromised releases, labelled independently and
/// scored by Gemini Decision 1: ordinary texts 0.26 at most, ten real ones
/// 0.96 and up, one borderline at 0.69 (a vendor installer that "contains a
/// malicious binary"). Gemini Decision 2 on the same kind of set (487 texts
/// of the 90 days to 2026-12-20, 12 real ones): ordinary texts 0.018 at
/// most, real ones 0.92 and up, the borderline one included. The other
/// providers were not measured. A new question, bound or model needs that
/// run again (`just calibrate`, `tests/port/calibrate.py`).
pub const WORDING_NO_BELOW: f64 = 0.4;

/// A character as Python's case-insensitive matching compares it with an
/// ASCII letter or digit: ASCII in lower case, the four other characters
/// that Python takes for an ASCII letter, and anything else as a byte no
/// pattern holds. `tests/port/phrase_gen.py` checks that list and the whole
/// search against Python's `re`.
fn fold(c: char) -> u8 {
    match c {
        '\u{130}' | '\u{131}' => b'i',
        '\u{17f}' => b's',
        '\u{212a}' => b'k',
        _ => u8::try_from(c)
            .ok()
            .filter(u8::is_ascii)
            .map_or(0xff, |b| b.to_ascii_lowercase()),
    }
}

fn folded(text: &str) -> Vec<u8> {
    text.chars().map(fold).collect()
}

fn holds(hay: &[u8], phrase: &str) -> bool {
    let p = phrase.as_bytes();
    !p.is_empty() && hay.windows(p.len()).any(|w| w == p)
}

/// The phrases of `MAL_RE`, every alternative spelled out.
fn mal_phrases() -> &'static [String] {
    static PHRASES: OnceLock<Vec<String>> = OnceLock::new();
    PHRASES.get_or_init(|| {
        let mut out: Vec<String> = vec!["backdoor".into(), "embedded malicious code".into()];
        for verb in ["was", "has been", "were"] {
            for done in ["added", "inserted", "introduced", "injected", "included"] {
                out.push(format!("malicious code {verb} {done}"));
            }
        }
        for verb in [
            "inserted",
            "injected",
            "introduced",
            "contain",
            "contains",
            "containing",
        ] {
            out.push(format!("{verb} malicious code"));
        }
        for sep in ["-", " "] {
            for what in ["attack", "compromise"] {
                out.push(format!("supply{sep}chain {what}"));
            }
        }
        for what in [
            "release",
            "tarball",
            "maintainer account",
            "package",
            "version",
        ] {
            out.push(format!("compromised {what}"));
        }
        out.push("trojanised".into());
        out.push("trojanized".into());
        out
    })
}

/// The phrases of `WIDE_RE`. On the same measured set the filter picks 357 of
/// 2240 texts and all 11 real compromised releases (a list of "malicious
/// code", "malicious package" and the like missed "contains a malicious
/// binary").
const WIDE: [&str; 14] = [
    "backdoor",
    "malicious",
    "malware",
    "trojan",
    "compromised",
    "supply-chain",
    "supply chain",
    "tampered",
    "tampering",
    "cwe-506",
    "cwe-507",
    "cwe-510",
    "cwe-511",
    "cwe-512",
];

/// Does the narrow pattern pick this text.
pub fn mal_hit(text: &str) -> bool {
    let f = folded(text);
    mal_phrases().iter().any(|p| holds(&f, p))
}

/// Does the wide pattern pick this text.
pub fn wide_hit(text: &str) -> bool {
    let f = folded(text);
    WIDE.iter().any(|p| holds(&f, p))
}

/// The digest an answer is stored under: 24 hex digits of SHA-256.
pub fn wording_digest(text: &str) -> String {
    hex(&sha256(text.as_bytes())).chars().take(24).collect()
}

/// `f"{x or ''}"` of a stored text field: a missing or false value is "",
/// a text is itself. Anything else is a damaged copy.
fn text_field<'a>(sug: &'a Map, key: &str) -> Result<&'a str, SourceError> {
    match sug.get(key) {
        None => Ok(""),
        Some(Value::String(s)) => Ok(s),
        Some(v) if !v.truthy() => Ok(""),
        Some(_) => Err(SourceError(
            "the local copy of the tracker is damaged".into(),
        )),
    }
}

/// The text judged: the record's title and the start of its description.
pub fn wording_text(sug: &Map) -> Result<String, SourceError> {
    Ok(format!(
        "{} {}",
        text_field(sug, "title")?,
        text_field(sug, "desc")?
    ))
}

/// Is this stored entry a probability we believe: a float (not an
/// integer) from 0 to 1. One test for the verdict, the re-asking and the
/// count.
pub fn good_answer(a: Option<&Value>) -> bool {
    a.and_then(|a| a.get("p"))
        .and_then(Value::as_number)
        .filter(|n| !n.is_int())
        .and_then(|n| n.as_f64())
        .is_some_and(|p| (0.0..=1.0).contains(&p))
}

/// The classifier's part of a check: switched on or not, the bound for
/// "yes", and the stored answers by digest.
pub struct Wording<'a> {
    pub on: bool,
    pub threshold: f64,
    pub answers: &'a Map,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordingVerdict {
    Yes,
    Unconfirmed,
    No,
}

/// Does this record say the release itself was compromised.
pub fn wording_verdict(sug: &Map, w: &Wording) -> Result<WordingVerdict, SourceError> {
    // The narrow pattern alone confirms nothing.
    let unconfirmed = |hit: bool| {
        if hit {
            WordingVerdict::Unconfirmed
        } else {
            WordingVerdict::No
        }
    };
    if !sug.contains_key("desc") {
        // Stored before the text was kept: only the old answer exists, and
        // no classifier can be asked about a text that is not there.
        return Ok(unconfirmed(sug.get("mal").is_some_and(Value::truthy)));
    }
    let text = wording_text(sug)?;
    let narrow = mal_hit(&text);
    if !w.on {
        return Ok(unconfirmed(narrow));
    }
    let a = if wide_hit(&text) {
        w.answers.get(&wording_digest(&text))
    } else {
        None
    };
    if good_answer(a)
        && let Some(p) = a.and_then(|a| a.get("p")).and_then(Value::as_f64)
    {
        return Ok(if p >= w.threshold {
            WordingVerdict::Yes
        } else if p <= WORDING_NO_BELOW {
            WordingVerdict::No
        } else {
            WordingVerdict::Unconfirmed
        });
    }
    // Not asked yet, refused, or the asking failed. The narrow pattern's
    // hit is then "not confirmed". A text only the wide filter picked stays
    // as it was before the classifier existed.
    Ok(unconfirmed(narrow))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert!(!mal_hit(
            "a malicious server could execute malicious code on the client"
        ));
        assert!(mal_hit(
            "Malicious code was added to the upstream tarballs, a backdoor in liblzma"
        ));
        assert!(mal_hit("TROJANIZED build"));
        assert!(mal_hit("a supply-chain Compromi\u{17f}e"));
        assert!(!mal_hit("contain  malicious code"));
        assert!(wide_hit("see cwe-507"));
        assert!(wide_hit("BAC\u{212a}DOOR"));
        assert!(!wide_hit("tamper"));
        assert_eq!(wording_digest("x").len(), 24);
    }
}
