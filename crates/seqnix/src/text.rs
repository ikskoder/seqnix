//! Feed text made safe for a terminal and a clipboard.

use crate::unicode_table::{OTHER, SPACE, WORD};
use std::cmp::Ordering;

fn in_table(table: &[(u32, u32)], c: char) -> bool {
    let cp = u32::from(c);
    table
        .binary_search_by(|&(lo, hi)| {
            if hi < cp {
                Ordering::Less
            } else if lo > cp {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// Unicode general category "Other": C0 and C1 controls (the single-byte
/// CSI 0x9b included), format characters (bidi overrides, zero-width),
/// private use and unassigned code points.
pub fn is_other(c: char) -> bool {
    in_table(OTHER, c)
}

/// Python's `str.isspace()`.
pub fn is_space(c: char) -> bool {
    in_table(SPACE, c)
}

/// Python's `\w` in a text pattern: letters and digits of any script, and
/// the underscore.
pub fn is_word(c: char) -> bool {
    in_table(WORD, c)
}

/// Every "Other" character becomes a space, runs of whitespace become one
/// space, the ends are trimmed, and text longer than `limit` characters is
/// cut to `limit - 1` and an ellipsis. An ESC sequence in a paste can end
/// bracketed paste, so exported text goes through the same filter. (No
/// caller passes a `limit` of 0.)
pub fn clean(text: &str, limit: usize) -> String {
    let mut out = String::with_capacity(text.len().min(limit.saturating_mul(4)));
    let mut gap = false;
    let mut chars = 0usize;
    for c in text.chars() {
        let c = if is_other(c) { ' ' } else { c };
        if is_space(c) {
            gap = true;
            continue;
        }
        if gap && !out.is_empty() {
            out.push(' ');
            chars = chars.saturating_add(1);
        }
        gap = false;
        out.push(c);
        chars = chars.saturating_add(1);
    }
    if chars > limit {
        let mut cut: String = out.chars().take(limit.saturating_sub(1)).collect();
        cut.push('\u{2026}');
        return cut;
    }
    out
}

/// Python's `repr()` of a text.
pub fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            // str.isprintable(): no "Other" and no separator but the space.
            c if is_other(c) || (is_space(c) && c != ' ') => {
                let n = u32::from(c);
                if n < 0x100 {
                    out.push_str(&format!("\\x{n:02x}"));
                } else if n < 0x10000 {
                    out.push_str(&format!("\\u{n:04x}"));
                } else {
                    out.push_str(&format!("\\U{n:08x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// `clean()` of a stored value: what is not a text is "".
pub fn clean_value(v: Option<&crate::json::Value>, limit: usize) -> String {
    match v {
        Some(crate::json::Value::String(s)) => clean(s, limit),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans() {
        assert_eq!(
            clean("  a\u{1b}[31m  b\tc\u{202e}d\u{9b}e  ", 160),
            "a [31m b c d e"
        );
        assert_eq!(clean("\u{a0}x\u{3000}y\u{2028}", 160), "x y");
        assert_eq!(clean("abcdef", 4), "abc\u{2026}");
        assert_eq!(clean("abcd", 4), "abcd");
        assert_eq!(clean("\u{e000}\u{378}ok", 160), "ok");
        assert_eq!(clean("", 160), "");
    }
}
