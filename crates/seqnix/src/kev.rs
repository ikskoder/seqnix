//! CISA KEV: what is actually being exploited. This is the reading of the
//! catalogue once it is downloaded; the download is the HTTP module's.
//!
//! Identifiers and dates are ASCII digits only and without a trailing
//! newline, a text field that is not text counts as empty, and the floor
//! and the shrink check count both the list and the entries that could be
//! read (counting the list only, a renamed `cveID` once read as a catalogue
//! without entries).

use crate::SourceError;
use crate::json::{Map, Value};
use crate::text::clean;
use crate::time::{Timestamp, parse_iso};

/// The version of the state files' layout.
pub const SCHEMA: i64 = 1;

/// CWEs of embedded malicious code: a compromised release, not a flaw.
pub const MAL_CWES: [&str; 5] = ["CWE-506", "CWE-507", "CWE-510", "CWE-511", "CWE-512"];

fn ascii_digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// `^CVE-\d{4}-\d{4,7}$`, ASCII digits, nothing after.
pub fn is_cve(s: &str) -> bool {
    s.strip_prefix("CVE-")
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(y, n)| ascii_digits(y, 4, 4) && ascii_digits(n, 4, 7))
}

/// `^\d{4}-\d\d-\d\d$`, ASCII digits, nothing after.
fn is_date(s: &str) -> bool {
    let mut parts = s.split('-');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(y), Some(m), Some(d), None)
            if ascii_digits(y, 4, 4) && ascii_digits(m, 2, 2) && ascii_digits(d, 2, 2)
    )
}

/// A text field: the string, or empty for anything else.
fn text<'a>(v: &'a Map, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// Whether any of the entry's CWEs is one of `MAL_CWES`, in list order: a
/// list or an object among them is a changed format and fails the whole
/// source there, unless a match came first.
fn malicious(v: &Map) -> Result<bool, SourceError> {
    let Some(cwes) = v.get("cwes").and_then(Value::as_array) else {
        return Ok(false);
    };
    for c in cwes {
        match c {
            Value::String(s) if MAL_CWES.contains(&s.as_str()) => return Ok(true),
            Value::Array(_) | Value::Object(_) => {
                return Err(SourceError(
                    "the format changed (a CWE entry that is not text)".into(),
                ));
            }
            _ => {}
        }
    }
    Ok(false)
}

/// Whole days from `a` to `b`, rounded down, as Python's `timedelta.days`.
fn days_between(a: Timestamp, b: Timestamp) -> i64 {
    b.0.saturating_sub(a.0).div_euclid(86_400_000_000)
}

/// The catalogue `data` to the KEV state: `{schema, released, fetched,
/// entries: {cve: {added, ransom, mal, vendor, product, name}}}`.
/// `previous_count` is the number of entries of the last good copy, and
/// `min_count` the size below which the list cannot be the real one.
pub fn parse_kev(
    data: &Value,
    previous_count: usize,
    min_count: usize,
    now: Timestamp,
) -> Result<Value, SourceError> {
    let vulns = data.get("vulnerabilities").and_then(Value::as_array);
    let Some(vulns) = vulns.filter(|v| v.len() >= min_count) else {
        return Err(SourceError(
            "the KEV format changed or the list is suspiciously short".into(),
        ));
    };
    // Compared as floats: count < old * 0.9.
    #[allow(clippy::cast_precision_loss)]
    if previous_count > 0 && (vulns.len() as f64) < (previous_count as f64) * 0.9 {
        return Err(SourceError(format!(
            "KEV shrank from {previous_count} to {} entries, not trusting it",
            vulns.len()
        )));
    }
    let mut entries = Map::new();
    for v in vulns {
        let Some(v) = v.as_object() else { continue };
        let Some(cve) = v.get("cveID").and_then(Value::as_str).filter(|c| is_cve(c)) else {
            continue;
        };
        let added = text(v, "dateAdded");
        let mut e = Map::new();
        e.insert(
            "added".into(),
            Value::from(if is_date(added) { added } else { "" }),
        );
        // The date by which CISA asks agencies to have the fix applied
        // (BOD 22-01): until then an entry counts as new (matching.rs).
        let due = text(v, "dueDate");
        e.insert(
            "due".into(),
            Value::from(if is_date(due) { due } else { "" }),
        );
        e.insert(
            "ransom".into(),
            Value::Bool(
                v.get("knownRansomwareCampaignUse").and_then(Value::as_str) == Some("Known"),
            ),
        );
        e.insert("mal".into(), Value::Bool(malicious(v)?));
        e.insert("vendor".into(), clean(text(v, "vendorProject"), 60).into());
        e.insert("product".into(), clean(text(v, "product"), 80).into());
        e.insert(
            "name".into(),
            clean(text(v, "vulnerabilityName"), 160).into(),
        );
        entries.insert(cve.to_string(), Value::Object(e));
    }
    let released = clean(
        data.get("dateReleased")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        40,
    );
    let fresh = parse_iso(&released).is_some_and(|rel| days_between(rel, now) <= 21);
    if !fresh {
        let shown: String = released.chars().take(10).collect();
        let shown = if shown.is_empty() { "?".into() } else { shown };
        return Err(SourceError(format!(
            "KEV has not been updated since {shown}"
        )));
    }
    // The counts again, of what could be read: a list of the usual length
    // whose identifiers no longer read (a renamed field) is no catalogue
    // without entries.
    #[allow(clippy::cast_precision_loss)]
    if entries.len() < min_count
        || (previous_count > 0 && (entries.len() as f64) < (previous_count as f64) * 0.9)
    {
        return Err(SourceError(format!(
            "only {} of the {} KEV entries can be read, not trusting it",
            entries.len(),
            vulns.len()
        )));
    }
    let mut out = Map::new();
    out.insert("schema".into(), Value::from(SCHEMA));
    out.insert("released".into(), released.into());
    out.insert("fetched".into(), now.iso().into());
    out.insert("entries".into(), Value::Object(entries));
    Ok(Value::Object(out))
}

/// A kept copy whole in shape: the schema, the count and every field of
/// every entry, whatever its age. Such a copy may still raise findings when
/// the download fails (an old KEV is still a KEV), and its count guards the
/// next download against a catalogue that shrank.
pub fn check_shape(k: &Value, min_count: usize) -> Result<(), SourceError> {
    let damaged = || SourceError("the local copy of KEV is damaged".into());
    if k.get("schema").and_then(Value::as_i64) != Some(SCHEMA) {
        return Err(damaged());
    }
    let entries = k
        .get("entries")
        .and_then(Value::as_object)
        .ok_or_else(damaged)?;
    if entries.len() < min_count {
        return Err(damaged());
    }
    // A copy made before `due` was kept is fetched again, not read as
    // "no due date".
    if !entries.iter().all(|(id, e)| {
        is_cve(id)
            && ["added", "due", "vendor", "product", "name"]
                .iter()
                .all(|key| e.get(key).and_then(Value::as_str).is_some())
            && ["ransom", "mal"]
                .iter()
                .all(|key| e.get(key).and_then(Value::as_bool).is_some())
    }) {
        return Err(damaged());
    }
    Ok(())
}

/// A kept copy, before it is used again because the server said the
/// catalogue did not change, or used to close findings when the download
/// fails: the checks a download passes (its shape, the count, released
/// within 21 days). A copy that fails them is downloaded.
pub fn check_copy(k: &Value, min_count: usize, now: Timestamp) -> Result<(), SourceError> {
    check_shape(k, min_count)?;
    let released = k
        .get("released")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if parse_iso(released).is_none_or(|rel| days_between(rel, now) > 21) {
        let shown: String = released.chars().take(10).collect();
        let shown = if shown.is_empty() { "?".into() } else { shown };
        return Err(SourceError(format!(
            "KEV has not been updated since {shown}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert!(is_cve("CVE-2024-3094") && is_cve("CVE-2024-1234567"));
        assert!(!is_cve("CVE-2024-123") && !is_cve("CVE-2024-12345678"));
        assert!(!is_cve("CVE-2024-3094\n") && !is_cve("cve-2024-3094"));
        assert!(is_date("2024-03-29") && !is_date("2024-3-29") && !is_date("2024-03-29-1"));
    }
}
