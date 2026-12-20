//! EPSS: the chance that a vulnerability is exploited within 30 days. This
//! is the reading of the daily file once it is downloaded.
//!
//! A score is a plain number from 0 to 1. Only readable rows count towards
//! the floor, and a row of a wanted CVE that cannot be read fails the file:
//! skipped, the CVE once had no score, and its finding fell from "high" to
//! "low" while the source counted as read.

use crate::SourceError;
use crate::json::{Map, Number, Value};
use crate::kev::SCHEMA;
use crate::process::{Job, RunError, run_job};
use crate::text::{clean, is_space};
use crate::time::{Timestamp, parse_iso};
use std::collections::HashSet;
use std::time::Duration;

/// More than the real file unpacks to many times over.
pub const MAX_UNPACKED: u64 = 300 << 20;

/// `gzip -dc` of `data`: `SEQNIX_GZIP` (an absolute path the Nix package
/// sets), else the first `gzip` on PATH, with an empty environment.
pub fn gunzip(data: &[u8], max: u64) -> Result<Vec<u8>, SourceError> {
    let prog = crate::process::find_program("SEQNIX_GZIP", "gzip")
        .ok_or_else(|| SourceError("program gzip not found".into()))?
        .to_string_lossy()
        .into_owned();
    let args = [prog.as_str(), "-dc"];
    let mut job = Job::new(&args, Duration::from_secs(120));
    job.input = Some(std::sync::Arc::new(data.to_vec()));
    job.env = Some(Vec::new());
    job.max_output = max;
    match run_job(&job) {
        Ok(out) if out.code == 0 => Ok(out.stdout),
        Ok(_) => Err(SourceError(
            "EPSS cannot be unpacked: the file is damaged".into(),
        )),
        Err(RunError::TooLarge) => Err(SourceError(
            "EPSS unpacks into a suspiciously large file".into(),
        )),
        Err(RunError::NotFound) => Err(SourceError("program gzip not found".into())),
        Err(_) => Err(SourceError("EPSS cannot be unpacked".into())),
    }
}

/// Python's `bytes.decode("ascii", errors="replace").strip()`.
fn ascii_line(raw: &[u8]) -> String {
    let s: String = raw
        .iter()
        .map(|b| {
            if b.is_ascii() {
                char::from(*b)
            } else {
                '\u{fffd}'
            }
        })
        .collect();
    s.trim_matches(is_space).to_string()
}

/// `score_date:([0-9T:\-+Z]+)` searched in a comment line.
fn score_date(line: &str) -> Option<String> {
    let (_, rest) = line.split_once("score_date:")?;
    let date: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, 'T' | ':' | '-' | '+' | 'Z'))
        .collect();
    (!date.is_empty()).then_some(date)
}

/// A score as Python's `float()` reads it, but only a plain number from 0
/// to 1 (a probability, and a percentile as a fraction).
fn score(s: &str) -> Option<f64> {
    // Rust's parser takes no `_` between digits, unlike Python's.
    s.trim_matches(is_space)
        .parse::<f64>()
        .ok()
        .filter(|x| (0.0..=1.0).contains(x))
}

/// The unpacked file to the EPSS state: `{schema, score_date, fetched,
/// scores: {cve: [epss, percentile]}}` for the CVEs in `wanted`.
pub fn parse_epss(
    csv: &[u8],
    wanted: &HashSet<String>,
    min_rows: usize,
    now: Timestamp,
) -> Result<Value, SourceError> {
    let mut scores = Map::new();
    let mut date: Option<String> = None;
    let mut rows = 0usize;
    // Wanted CVEs with a row that cannot be read.
    let mut unreadable = 0usize;
    let body = csv.strip_suffix(b"\n").unwrap_or(csv);
    for raw in body.split(|b| *b == b'\n') {
        let line = ascii_line(raw);
        if line.starts_with('#') {
            // Every comment line sets it.
            date = score_date(&line);
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        let read = match parts.as_slice() {
            [cve, _, _] if *cve == "cve" => continue,
            [cve, epss, pct] => match (score(epss), score(pct)) {
                (Some(e), Some(p)) => Some((*cve, e, p)),
                _ => None,
            },
            _ => None,
        };
        let Some((cve, e, p)) = read else {
            // The score of a CVE we need, unreadable: not "no score".
            if parts.first().is_some_and(|c| wanted.contains(*c)) {
                unreadable = unreadable.saturating_add(1);
            }
            continue;
        };
        rows = rows.saturating_add(1);
        if !wanted.contains(cve) {
            continue;
        }
        let pair: Vec<Value> = [e, p]
            .into_iter()
            .filter_map(Number::from_f64)
            .map(Value::Number)
            .collect();
        scores.insert(cve.to_string(), Value::Array(pair));
    }
    if rows < min_rows {
        return Err(SourceError(format!(
            "EPSS has only {rows} rows, the format changed"
        )));
    }
    let fresh = date
        .as_deref()
        .and_then(parse_iso)
        .is_some_and(|d| now.0.saturating_sub(d.0).div_euclid(86_400_000_000) <= 7);
    if !fresh {
        // A file without a date is shown as "None".
        let shown: String = date.as_deref().unwrap_or("None").chars().take(10).collect();
        return Err(SourceError(format!(
            "EPSS scores are out of date (from {})",
            clean(&shown, 10)
        )));
    }
    if unreadable > 0 {
        return Err(SourceError(format!(
            "EPSS: the scores of {unreadable} vulnerabilities this check needs cannot be read, the file is not used"
        )));
    }
    let mut out = Map::new();
    out.insert("schema".into(), Value::from(SCHEMA));
    out.insert("score_date".into(), date.map_or(Value::Null, Value::from));
    out.insert("fetched".into(), now.iso().into());
    // Kept beside the scores: an empty or cut `scores` is a damaged copy,
    // not "no CVE has a score" (an empty list is a real answer).
    out.insert(
        "count".into(),
        Value::from(i64::try_from(scores.len()).unwrap_or(i64::MAX)),
    );
    out.insert("scores".into(), Value::Object(scores));
    Ok(Value::Object(out))
}
/// A kept copy, before it is used again because the day's file did not
/// change: its shape and scores no older than 7 days, as a download.
pub fn check_copy(e: &Value, now: Timestamp) -> Result<(), SourceError> {
    let damaged = || SourceError("the local copy of EPSS is damaged".into());
    if e.get("schema").and_then(Value::as_i64) != Some(SCHEMA)
        || !e.get("scores").and_then(Value::as_object).is_some_and(|scores| {
            scores.values().all(|pair| {
                matches!(pair.as_array(), Some([score, percentile])
                    if [score, percentile].iter().all(|n| n.as_f64().is_some_and(|x| (0.0..=1.0).contains(&x))))
            }) && e
                .get("count")
                .and_then(Value::as_i64)
                .and_then(|n| usize::try_from(n).ok())
                == Some(scores.len())
        })
    {
        return Err(damaged());
    }
    let date = e.get("score_date").and_then(Value::as_str);
    let fresh = date
        .and_then(parse_iso)
        .is_some_and(|d| now.0.saturating_sub(d.0).div_euclid(86_400_000_000) <= 7);
    if !fresh {
        let shown: String = date.unwrap_or("None").chars().take(10).collect();
        return Err(SourceError(format!(
            "EPSS scores are out of date (from {})",
            clean(&shown, 10)
        )));
    }
    Ok(())
}
