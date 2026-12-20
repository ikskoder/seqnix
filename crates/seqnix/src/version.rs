//! Versions: comparison, tracker constraints, and the three-valued verdict.
//!
//! The rule this module carries: a version is judged against the record's
//! `version_constraints` with three answers, and "unknown" is never
//! "unaffected". There is deliberately no conversion from `Verdict` to
//! `bool`: a caller has to say what it does with "unknown".

use std::cmp::Ordering;

/// Is the installed version affected by a record?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Affected,
    Unaffected,
    /// The data does not say. Never read as "unaffected".
    Unknown,
}

/// A comparison operator of a constraint clause.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

/// One parsed tracker constraint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Constraint {
    /// `*`: every version.
    Any,
    /// An interval (all bounds must hold) or a list of alternative equalities.
    Clauses(Vec<(Op, String)>),
}

/// Prerelease markers, which sort before the release they precede.
const PRE: [&str; 6] = ["pre", "rc", "alpha", "beta", "dev", "preview"];

/// Runs of ASCII digits or ASCII letters, everything else separates.
///
/// Digits of other scripts are no digits here: a version written in those
/// has fewer components, and the clause parser refuses it, so such input
/// ends as "unknown": the safe direction.
pub fn comps(v: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start: Option<(usize, bool)> = None;
    for (i, ch) in v.char_indices() {
        let class = if ch.is_ascii_digit() {
            Some(true)
        } else if ch.is_ascii_alphabetic() {
            Some(false)
        } else {
            None
        };
        match (start, class) {
            (Some((_, digit)), Some(d)) if digit == d => {}
            (Some((s, _)), _) => {
                if let Some(run) = v.get(s..i) {
                    out.push(run);
                }
                start = class.map(|d| (i, d));
            }
            (None, Some(d)) => start = Some((i, d)),
            (None, None) => {}
        }
    }
    if let Some((s, _)) = start
        && let Some(run) = v.get(s..)
    {
        out.push(run);
    }
    out
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Numeric comparison of two digit strings of any length, without parsing
/// them into an integer that could overflow (a date-time in a version is
/// longer than u64).
fn cmp_digits(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn is_pre(s: &str) -> bool {
    PRE.iter().any(|p| s.eq_ignore_ascii_case(p))
}

/// Nix-style version comparison, with one fix: rc, alpha, beta and the like
/// sort before the release. (Plain Nix puts 8.0rc1 after 8.0, which would
/// read a release candidate as "already past the fix".)
///
/// Two number parts that differ only by leading zeros ("01" and "1") are
/// equal and the comparison goes on, as in Nix: `2026.01.04` is before
/// `2026.1.10`. (Calling them "greater" both ways would put such a version
/// past every bound written the other way.)
pub fn vercmp(a: &str, b: &str) -> Ordering {
    let ca = comps(a);
    let cb = comps(b);
    let n = ca.len().max(cb.len());
    for i in 0..n {
        let x = ca.get(i).copied().unwrap_or("");
        let y = cb.get(i).copied().unwrap_or("");
        if x == y {
            continue;
        }
        let (xn, yn) = (is_digits(x), is_digits(y));
        if xn && yn {
            match cmp_digits(x, y) {
                Ordering::Equal => continue,
                other => return other,
            }
        }
        let (xp, yp) = (is_pre(x), is_pre(y));
        if xp && !yp {
            return Ordering::Less;
        }
        if yp && !xp {
            return Ordering::Greater;
        }
        if x.is_empty() {
            return Ordering::Less;
        }
        if y.is_empty() {
            return Ordering::Greater;
        }
        if xn != yn {
            // letters sort before numbers
            return if xn {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        return if x < y {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    Ordering::Equal
}

/// The major.minor series of a version, when both are numbers.
pub fn series(v: &str) -> Option<(&str, &str)> {
    let c = comps(v);
    match (c.first(), c.get(1)) {
        (Some(a), Some(b)) if is_digits(a) && is_digits(b) => Some((a, b)),
        _ => None,
    }
}

/// Characters a version may hold after its first digit.
fn version_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '~')
}

/// `\s*(<=|=<|>=|=>|<|>|==|=)?\s*v?(\d[A-Za-z0-9._+\-~]*)\s*$`, tried the way
/// the regex engine tries it: the first operator that lets the rest match.
fn parse_clause(part: &str) -> Option<(Option<Op>, &str)> {
    const OPS: [(&str, Op); 8] = [
        ("<=", Op::Le),
        ("=<", Op::Le),
        (">=", Op::Ge),
        ("=>", Op::Ge),
        ("<", Op::Lt),
        (">", Op::Gt),
        ("==", Op::Eq),
        ("=", Op::Eq),
    ];
    let s = part.trim_start();
    for (text, op) in OPS {
        if let Some(rest) = s.strip_prefix(text)
            && let Some(ver) = clause_version(rest)
        {
            return Some((Some(op), ver));
        }
    }
    clause_version(s).map(|ver| (None, ver))
}

fn clause_version(rest: &str) -> Option<&str> {
    let rest = rest.trim();
    let rest = match rest.strip_prefix('v') {
        Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) => r,
        _ => rest,
    };
    if !rest.starts_with(|c: char| c.is_ascii_digit()) || !rest.chars().all(version_char) {
        return None;
    }
    Some(rest)
}

/// "7.4.x" is a wildcard, not a version.
fn is_wildcard(ver: &str) -> bool {
    ver.split('.').any(|p| p == "x" || p == "X")
}

/// CNAs write "0" for "from the beginning", not for version 0.
fn is_zero(ver: &str) -> bool {
    ver.split('.').all(|p| p == "0") && ver.starts_with('0')
}

/// One tracker constraint, or None when it cannot be parsed.
///
/// The tracker formats them as `=<X` (less or equal), `<X` (less than) or
/// `==X` (the CVE's raw version field, which CNAs fill with free text such as
/// "< 1.19.5" or ">= 7.4, < 7.4.3").
pub fn parse_constraint(cstr: &str) -> Option<Constraint> {
    let s = cstr.trim();
    if s == "*" {
        return Some(Constraint::Any);
    }
    let (parts, default): (Vec<&str>, Op) = if let Some(r) = s.strip_prefix("=<") {
        (vec![r], Op::Le)
    } else if let Some(r) = s.strip_prefix("==") {
        (r.split(',').collect(), Op::Eq)
    } else if let Some(r) = s.strip_prefix('<') {
        (vec![r], Op::Lt)
    } else {
        return None;
    };
    let mut clauses = Vec::new();
    for part in parts {
        let (op, ver) = parse_clause(part)?;
        if matches!(default, Op::Lt | Op::Le) && op.is_some() {
            return None; // "<" followed by another operator is not a version
        }
        let op = op.unwrap_or(default);
        if is_wildcard(ver) {
            return None;
        }
        if op == Op::Eq && is_zero(ver) {
            return None;
        }
        clauses.push((op, ver.to_string()));
    }
    // ">= 7.4, < 7.4.3, >= 8.0, < 8.2" is two ranges written as one list,
    // and ANDing them would match nothing.
    let lower = clauses
        .iter()
        .filter(|(op, _)| matches!(op, Op::Gt | Op::Ge))
        .count();
    let upper = clauses
        .iter()
        .filter(|(op, _)| matches!(op, Op::Lt | Op::Le))
        .count();
    if lower > 1
        || upper > 1
        || clauses.is_empty()
        || ((lower > 0 || upper > 0) && clauses.iter().any(|(op, _)| *op == Op::Eq))
    {
        return None;
    }
    Some(Constraint::Clauses(clauses))
}

/// Some(true), Some(false), or None when it cannot be told.
///
/// None is for "through X" against a version that only extends X: "=<10.6"
/// against 10.6p1, "=<2.42" against 2.42-103, "==8.0" against 8.0.1. Whether
/// the author meant to include those is not in the data.
pub fn holds(v: &str, op: Op, bound: &str) -> Option<bool> {
    if v != bound && (snapshot(v) || snapshot(bound)) {
        return None;
    }
    let cv = comps(v);
    let cb = comps(bound);
    if matches!(op, Op::Le | Op::Eq) && cv.len() > cb.len() && cv.starts_with(&cb) {
        return None;
    }
    let c = vercmp(v, bound);
    Some(match op {
        Op::Lt => c == Ordering::Less,
        Op::Le => c != Ordering::Greater,
        Op::Gt => c == Ordering::Greater,
        Op::Ge => c != Ordering::Less,
        Op::Eq => c == Ordering::Equal,
    })
}

pub fn snapshot(v: &str) -> bool {
    v.split(['.', '-', '_']).any(|s| {
        matches!(
            s.to_ascii_lowercase().as_str(),
            "unstable" | "git" | "nightly" | "snapshot"
        )
    })
}

/// A version the tool is willing to judge at all.
pub fn plausible_version(v: &str) -> bool {
    (1..=60).contains(&v.len())
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars().all(version_char)
}

/// Is `version` affected, given the record's (status, constraint) pairs?
///
/// A constraint that is not a string arrives as None and counts as one that
/// could not be parsed.
///
/// CVE records routinely drop lower bounds: OpenSSL arrives as four separate
/// "<3.0.24", "<3.5.10", "<4.0.4", "<4.1.1". A plain OR would call 3.5.10
/// affected because it is below 4.0.4. So when there are several bare upper
/// bounds, the one from the same major.minor series decides, and if no bound
/// shares the series the answer is "unknown" unless the version is past all
/// of them.
///
/// A record that names single versions ("==1.3.1") usually names examples,
/// so any other version is "unknown", never "unaffected".
///
/// A constraint of status "unknown" says that nobody knows for the versions
/// it covers: a version inside it (or one it cannot be compared with) is
/// "unknown" unless an "affected" constraint holds. Other statuses
/// ("unaffected") are not counted.
pub fn judge(version: &str, constraints: &[(&str, Option<&str>)]) -> Verdict {
    if !plausible_version(version) {
        return Verdict::Unknown;
    }
    let mut uppers: Vec<(Op, String)> = Vec::new();
    let mut ranged: Vec<Vec<(Op, String)>> = Vec::new();
    let mut exact: Vec<String> = Vec::new();
    let mut unknown = false;
    for (status, cstr) in constraints {
        if *status == "unknown" {
            let inside = match cstr.and_then(parse_constraint) {
                None | Some(Constraint::Any) => true,
                Some(Constraint::Clauses(clauses))
                    if clauses.iter().all(|(op, _)| *op == Op::Eq) =>
                {
                    clauses
                        .iter()
                        .any(|(op, b)| holds(version, *op, b) != Some(false))
                }
                Some(Constraint::Clauses(clauses)) => !clauses
                    .iter()
                    .any(|(op, b)| holds(version, *op, b) == Some(false)),
            };
            unknown |= inside;
            continue;
        }
        if *status != "affected" {
            continue;
        }
        match cstr.and_then(parse_constraint) {
            None => unknown = true,
            Some(Constraint::Any) => return Verdict::Affected,
            Some(Constraint::Clauses(clauses)) => match clauses.as_slice() {
                [(op @ (Op::Lt | Op::Le), b)] => {
                    // two products often repeat one bound
                    if !uppers.iter().any(|(o, x)| o == op && x == b) {
                        uppers.push((*op, b.clone()));
                    }
                }
                _ if clauses.iter().all(|(op, _)| *op == Op::Eq) => {
                    exact.extend(clauses.into_iter().map(|(_, b)| b))
                }
                _ => ranged.push(clauses),
            },
        }
    }
    for clauses in &ranged {
        let got: Vec<Option<bool>> = clauses
            .iter()
            .map(|(op, b)| holds(version, *op, b))
            .collect();
        if got.iter().all(|g| *g == Some(true)) {
            return Verdict::Affected;
        }
        if !got.contains(&Some(false)) {
            unknown = true;
        }
    }
    if !uppers.is_empty() {
        let mine: Vec<&(Op, String)> = if uppers.len() == 1 {
            uppers.iter().collect()
        } else {
            let own = series(version);
            let m: Vec<&(Op, String)> = uppers
                .iter()
                .filter(|(_, b)| own.is_some() && series(b) == own)
                .collect();
            if m.is_empty()
                && !uppers
                    .iter()
                    .all(|(op, b)| holds(version, *op, b) == Some(false))
            {
                unknown = true;
            }
            m
        };
        let got: Vec<Option<bool>> = mine.iter().map(|(op, b)| holds(version, *op, b)).collect();
        if got.contains(&Some(true)) {
            return Verdict::Affected;
        }
        if got.contains(&None) {
            unknown = true;
        }
    }
    if !exact.is_empty() {
        if exact
            .iter()
            .any(|e| holds(version, Op::Eq, e) == Some(true))
        {
            return Verdict::Affected;
        }
        unknown = true;
    }
    if unknown || (uppers.is_empty() && ranged.is_empty() && exact.is_empty()) {
        return Verdict::Unknown;
    }
    Verdict::Unaffected
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    fn cl(op: Op, v: &str) -> (Op, String) {
        (op, v.to_string())
    }
    fn a(c: &str) -> (&str, Option<&str>) {
        ("affected", Some(c))
    }

    // The selftest cases of the first version, one for one.
    #[test]
    fn vercmp_cases() {
        assert_eq!(vercmp("1.1.1w", "1.1.1zk"), Less, "letters");
        assert_eq!(vercmp("10.6p1", "10.6p2"), Less, "p-level");
        assert_eq!(vercmp("8.22.0", "8.2"), Greater, "8.22 vs 8.2");
        assert_eq!(vercmp("8.0rc1", "8.0"), Less, "rc before release");
        assert_eq!(vercmp("2.42-103", "2.42"), Greater, "nix revision");
        assert_eq!(vercmp("6.18.59", "6.18.59"), Equal, "equal");
        assert_eq!(vercmp("202608", "202602"), Greater, "date-like");
        assert_eq!(
            vercmp("1.1.1a", "1.1.1"),
            Greater,
            "letter release is newer"
        );
    }

    #[test]
    fn constraint_cases() {
        use Constraint::Clauses;
        assert_eq!(
            parse_constraint("<4.12.0"),
            Some(Clauses(vec![cl(Op::Lt, "4.12.0")])),
            "lt"
        );
        assert_eq!(
            parse_constraint("=<14.0"),
            Some(Clauses(vec![cl(Op::Le, "14.0")])),
            "le"
        );
        assert_eq!(
            parse_constraint("==26.06.0"),
            Some(Clauses(vec![cl(Op::Eq, "26.06.0")])),
            "eq"
        );
        assert_eq!(
            parse_constraint("==< 1.19.5"),
            Some(Clauses(vec![cl(Op::Lt, "1.19.5")])),
            "free text lt"
        );
        assert_eq!(
            parse_constraint("==>= 7.4, < 7.4.3"),
            Some(Clauses(vec![cl(Op::Ge, "7.4"), cl(Op::Lt, "7.4.3")])),
            "range"
        );
        assert_eq!(
            parse_constraint("=== 8.0rc1"),
            Some(Clauses(vec![cl(Op::Eq, "8.0rc1")])),
            "double eq"
        );
        assert_eq!(parse_constraint("=<edk2-stable202608"), None, "unparseable");
        assert_eq!(parse_constraint("*"), Some(Constraint::Any), "star");
    }

    #[test]
    fn judge_cases() {
        use Verdict::{Affected, Unaffected, Unknown};
        assert_eq!(judge("1.2.0", &[a("<1.2.1")]), Affected, "below fix");
        assert_eq!(judge("1.2.1", &[a("<1.2.1")]), Unaffected, "at fix");
        let ssl = [
            a("<3.0.24"),
            a("<4.1.1"),
            a("<4.0.4"),
            a("<3.5.10"),
            a("<1.0.2zt"),
            a("<1.1.1zk"),
        ];
        assert_eq!(judge("1.1.1w", &ssl), Affected, "openssl 1.1.1w");
        assert_eq!(
            judge("3.5.10", &ssl),
            Unaffected,
            "openssl 3.5.10 not below its own series bound"
        );
        assert_eq!(judge("3.5.9", &ssl), Affected, "openssl 3.5.9");
        assert_eq!(
            judge("3.6.5", &ssl),
            Unknown,
            "openssl 3.6.5 has no bound in its series"
        );
        assert_eq!(judge("4.2.0", &ssl), Unaffected, "openssl past every bound");
        assert_eq!(
            judge("7.4.2", &[a("==>= 7.4, < 7.4.3")]),
            Affected,
            "inside range"
        );
        assert_eq!(
            judge("7.3.9", &[a("==>= 7.4, < 7.4.3")]),
            Unaffected,
            "below range"
        );
        assert_eq!(judge("1.18.4", &[]), Unknown, "no constraints");
        assert_eq!(
            judge("202602", &[a("=<edk2-stable202608")]),
            Unknown,
            "unparseable"
        );
        assert_eq!(
            judge("8.22.0", &[a("==8.2")]),
            Unknown,
            "exact version named, another installed"
        );
        assert_eq!(
            judge("10.6p1", &[a("=<10.6")]),
            Unknown,
            "'through 10.6' against 10.6p1"
        );
        assert_eq!(
            judge("2.42-103", &[a("=<2.42")]),
            Unknown,
            "'through 2.42' against a nix revision"
        );
        assert_eq!(judge("10.5p2", &[a("=<10.6")]), Affected, "below 'through'");
        assert_eq!(judge("10.7", &[a("=<10.6")]), Unaffected, "past 'through'");
        assert_eq!(
            judge("1.1.0", &[a("<1.2.1"), a("<1.2.1")]),
            Affected,
            "duplicate bound"
        );
        assert_eq!(
            judge("8.1", &[a("==>= 7.4, < 7.4.3, >= 8.0, < 8.2")]),
            Unknown,
            "two ranges in one list"
        );
    }

    // Beyond the selftest: the edges where a comparison goes wrong easily.
    #[test]
    fn port_edges() {
        use Verdict::{Affected, Unaffected, Unknown};
        assert_eq!(judge("1.2.0", &[a("==1.2.0, 1.2.2")]), Affected);
        assert_eq!(judge("1.2.1", &[a("==1.2.0, 1.2.2")]), Unknown);
        assert_eq!(judge("0-unstable-2026-12-12", &[a("<1.2.1")]), Unknown);
        assert_eq!(
            judge("0-unstable-2026-12-12", &[a("==0-unstable-2026-12-12")]),
            Affected
        );
        // longer than u64, compared without parsing
        assert_eq!(
            vercmp("1.20261113120000123456789", "1.20261113120000123456788"),
            Greater
        );
        // leading zeros: the same number, the next part decides
        assert_eq!(vercmp("1.01", "1.1"), Equal);
        assert_eq!(vercmp("1.1", "1.01"), Equal);
        assert_eq!(vercmp("1.02.0", "1.2.1"), Less);
        assert_eq!(vercmp("1.2.1", "1.02.0"), Greater);
        assert_eq!(vercmp("2026.01.04", "2026.1.10"), Less);
        assert_eq!(judge("2026.01.04", &[a("<2026.1.10")]), Verdict::Affected);
        // a constraint that is not a string, a version with odd characters
        assert_eq!(judge("1.0", &[("affected", None)]), Unknown);
        assert_eq!(judge("1.0\n", &[a("<2.0")]), Unknown);
        assert_eq!(judge("１.0", &[a("<2.0")]), Unknown);
        // other scripts' digits in a bound: refused, so unknown, not unaffected
        assert_eq!(parse_constraint("<٣.0"), None);
        assert_eq!(
            parse_constraint("==v1.2"),
            Some(Constraint::Clauses(vec![cl(Op::Eq, "1.2")]))
        );
        assert_eq!(parse_constraint("==7.4.x"), None);
        assert_eq!(parse_constraint("==0"), None);
        assert_eq!(parse_constraint("==0.0.0"), None);
        assert_eq!(
            parse_constraint("<= 1.0"),
            None,
            "'<' followed by another operator"
        );
        assert_eq!(parse_constraint(""), None);
        assert_eq!(parse_constraint("==,"), None);
        // a non-affected status is ignored, not counted
        assert_eq!(judge("1.0", &[("unaffected", Some("<2.0"))]), Unknown);
        // "unknown" covers its versions: neither affected nor past them
        let open = [a("<1.0"), ("unknown", Some(">=1.0"))];
        assert_eq!(judge("1.2", &open), Unknown, "inside the unknown range");
        assert_eq!(judge("0.9", &open), Affected, "affected wins");
        let below = [a("<1.0"), ("unknown", Some("<1.5"))];
        assert_eq!(judge("2.0", &below), Unaffected, "past the unknown range");
        assert_eq!(judge("1.2", &below), Unknown);
        assert_eq!(judge("1.2", &[a("<1.0"), ("unknown", None)]), Unknown);
        assert_eq!(judge("1.2", &[a("<1.0"), ("unknown", Some("*"))]), Unknown);
    }
}
