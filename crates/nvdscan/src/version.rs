//! vulnix's version comparison (`utils.compare_versions`, its port of
//! Nix's `names.cc`), kept apart from seqnix's own: the name-match scan has
//! to give vulnix's answers, quirks included.
//!
//! One deliberate difference: a part of a version written in digits of
//! another script ("١٢") is a number for vulnix (Python's `int()` reads
//! it) and text here. Store names cannot hold such characters, NVD versions
//! do not.

use std::cmp::Ordering;

/// `.` and `-` separate, ASCII digits and everything else form groups.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Category {
    Separator,
    Digit,
    Other,
}

fn category(c: char) -> Category {
    match c {
        '.' | '-' => Category::Separator,
        '0'..='9' => Category::Digit,
        _ => Category::Other,
    }
}

/// The groups of digits or of other characters, separators dropped.
fn components(v: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start: Option<(usize, Category)> = None;
    for (i, c) in v.char_indices() {
        let cat = category(c);
        match start {
            Some((_, prev)) if prev == cat => {}
            Some((s, prev)) => {
                if prev != Category::Separator
                    && let Some(g) = v.get(s..i)
                {
                    out.push(g);
                }
                start = Some((i, cat));
            }
            None => start = Some((i, cat)),
        }
    }
    if let Some((s, prev)) = start
        && prev != Category::Separator
        && let Some(g) = v.get(s..)
    {
        out.push(g);
    }
    out
}

/// A group of ASCII digits as Python's `int()` reads it: its digits without
/// leading zeros. Anything else is not a number.
fn number(s: &str) -> Option<&str> {
    // Past 4300 digits Python's `int()` refuses the text.
    (!s.is_empty() && s.len() <= 4300 && s.bytes().all(|b| b.is_ascii_digit())).then(|| {
        let t = s.trim_start_matches('0');
        if t.is_empty() { "0" } else { t }
    })
}

/// Two numbers of any length.
fn num_lt(a: &str, b: &str) -> bool {
    (a.len(), a) < (b.len(), b)
}

/// `components_lt`.
fn components_lt(left: &str, right: &str) -> bool {
    let (l, r) = (number(left), number(right));
    match (l, r) {
        (Some(a), Some(b)) => return num_lt(a, b),
        _ if left.is_empty() && r.is_some() => return true,
        _ if left == "pre" && right != "pre" => return true,
        _ if right == "pre" => return false,
        (_, Some(_)) => return true,
        (Some(_), _) => return false,
        _ => {}
    }
    left < right
}

/// `compare_versions`: Less when `left` is older.
pub fn compare(left: &str, right: &str) -> Ordering {
    if left == right {
        return Ordering::Equal;
    }
    let (a, b) = (components(left), components(right));
    for i in 0..a.len().max(b.len()) {
        let lc = a.get(i).copied().unwrap_or("");
        let rc = b.get(i).copied().unwrap_or("");
        if lc == rc {
            continue;
        }
        if components_lt(lc, rc) {
            return Ordering::Less;
        }
        if components_lt(rc, lc) {
            return Ordering::Greater;
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    #[test]
    fn as_vulnix() {
        assert_eq!(compare("1.0", "1.0.1"), Less);
        assert_eq!(compare("2.3a", "2.3"), Greater);
        assert_eq!(compare("1.0pre1", "1.0"), Less);
        assert_eq!(compare("1.0", "1.00"), Equal);
        assert_eq!(compare("1.2", "1.10"), Less);
        assert_eq!(compare("a", "b"), Less);
        assert_eq!(compare("1.0rc1", "1.0"), Greater);
        assert_eq!(
            compare("99999999999999999999999", "100000000000000000000000"),
            Less
        );
        assert_eq!(compare("", "1"), Less);
        assert_eq!(compare("..", "-"), Equal);
        assert_eq!(components("1.2-rc3..x"), vec!["1", "2", "rc", "3", "x"]);
    }
}
