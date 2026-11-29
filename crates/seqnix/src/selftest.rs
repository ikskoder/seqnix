//! `seqnix selftest`: the pure-logic checks, run at build time so a broken
//! matcher fails the rebuild. The cases are the selftest cases of the first
//! version. A failure is printed with Rust's own notation of the values.

use crate::kernel::{KernelVerdict, Kind, Range, kernel_judge};
use crate::store::parse_store_name;
use crate::text::clean;
use crate::version::{Constraint, Op, Verdict, judge, parse_constraint, vercmp};
use crate::wording::mal_hit;
use std::cmp::Ordering::{self, Equal, Greater, Less};
use std::fmt::Debug;

struct Run {
    fails: Vec<String>,
}

impl Run {
    fn eq<T: PartialEq + Debug>(&mut self, got: T, want: T, what: &str) {
        if got != want {
            self.fails
                .push(format!("{what}: got {got:?}, expected {want:?}"));
        }
    }
}

fn cmp(a: &str, b: &str) -> Ordering {
    vercmp(a, b)
}

fn clauses(list: &[(Op, &str)]) -> Option<Constraint> {
    Some(Constraint::Clauses(
        list.iter().map(|(o, v)| (*o, (*v).to_string())).collect(),
    ))
}

fn aff(c: &str) -> (&str, Option<&str>) {
    ("affected", Some(c))
}

fn range(lo: &str, hi: &str, kind: Kind) -> Range {
    Range {
        lo: lo.into(),
        hi: hi.into(),
        kind,
    }
}

fn store(name: &str) -> Option<(String, String, String)> {
    parse_store_name(name).map(|s| (s.pname, s.version, s.output))
}

fn some(a: &str, b: &str, c: &str) -> Option<(String, String, String)> {
    Some((a.into(), b.into(), c.into()))
}

/// Every case; the lines to print and the exit code.
pub fn selftest() -> (Vec<String>, i32) {
    use KernelVerdict as K;
    use Verdict::{Affected, Unaffected, Unknown};
    let mut t = Run { fails: Vec::new() };
    t.eq(cmp("1.1.1w", "1.1.1zk"), Less, "vercmp letters");
    t.eq(cmp("10.6p1", "10.6p2"), Less, "vercmp p-level");
    t.eq(cmp("8.22.0", "8.2"), Greater, "vercmp 8.22 vs 8.2");
    t.eq(cmp("8.0rc1", "8.0"), Less, "vercmp rc before release");
    t.eq(cmp("2.42-103", "2.42"), Greater, "vercmp nix revision");
    t.eq(cmp("6.18.59", "6.18.59"), Equal, "vercmp equal");
    t.eq(cmp("202608", "202602"), Greater, "vercmp date-like");
    t.eq(
        parse_constraint("<4.12.0"),
        clauses(&[(Op::Lt, "4.12.0")]),
        "constraint lt",
    );
    t.eq(
        parse_constraint("=<14.0"),
        clauses(&[(Op::Le, "14.0")]),
        "constraint le",
    );
    t.eq(
        parse_constraint("==26.06.0"),
        clauses(&[(Op::Eq, "26.06.0")]),
        "constraint eq",
    );
    t.eq(
        parse_constraint("==< 1.19.5"),
        clauses(&[(Op::Lt, "1.19.5")]),
        "constraint free text lt",
    );
    t.eq(
        parse_constraint("==>= 7.4, < 7.4.3"),
        clauses(&[(Op::Ge, "7.4"), (Op::Lt, "7.4.3")]),
        "constraint range",
    );
    t.eq(
        parse_constraint("=== 8.0rc1"),
        clauses(&[(Op::Eq, "8.0rc1")]),
        "constraint double eq",
    );
    t.eq(
        parse_constraint("=<edk2-stable202608"),
        None,
        "constraint unparseable",
    );
    t.eq(
        parse_constraint("*"),
        Some(Constraint::Any),
        "constraint star",
    );
    t.eq(
        judge("1.2.0", &[aff("<1.2.1")]),
        Affected,
        "judge below fix",
    );
    t.eq(judge("1.2.1", &[aff("<1.2.1")]), Unaffected, "judge at fix");
    let ssl = [
        aff("<3.0.24"),
        aff("<4.1.1"),
        aff("<4.0.4"),
        aff("<3.5.10"),
        aff("<1.0.2zt"),
        aff("<1.1.1zk"),
    ];
    t.eq(judge("1.1.1w", &ssl), Affected, "judge openssl 1.1.1w");
    t.eq(
        judge("3.5.10", &ssl),
        Unaffected,
        "judge openssl 3.5.10 not below its own series bound",
    );
    t.eq(judge("3.5.9", &ssl), Affected, "judge openssl 3.5.9");
    t.eq(
        judge("3.6.5", &ssl),
        Unknown,
        "judge openssl 3.6.5 has no bound in its series",
    );
    t.eq(
        judge("4.2.0", &ssl),
        Unaffected,
        "judge openssl past every bound",
    );
    t.eq(
        judge("7.4.2", &[aff("==>= 7.4, < 7.4.3")]),
        Affected,
        "judge inside range",
    );
    t.eq(
        judge("7.3.9", &[aff("==>= 7.4, < 7.4.3")]),
        Unaffected,
        "judge below range",
    );
    t.eq(judge("1.18.4", &[]), Unknown, "judge no constraints");
    t.eq(
        judge("202602", &[aff("=<edk2-stable202608")]),
        Unknown,
        "judge unparseable",
    );
    t.eq(
        judge("8.22.0", &[aff("==8.2")]),
        Unknown,
        "judge exact version named, another installed",
    );
    t.eq(
        judge("10.6p1", &[aff("=<10.6")]),
        Unknown,
        "judge 'through 10.6' against 10.6p1",
    );
    t.eq(
        judge("2.42-103", &[aff("=<2.42")]),
        Unknown,
        "judge 'through 2.42' against a nix revision",
    );
    t.eq(
        judge("10.5p2", &[aff("=<10.6")]),
        Affected,
        "judge below 'through'",
    );
    t.eq(
        judge("10.7", &[aff("=<10.6")]),
        Unaffected,
        "judge past 'through'",
    );
    t.eq(
        judge("1.1.0", &[aff("<1.2.1"), aff("<1.2.1")]),
        Affected,
        "judge duplicate bound",
    );
    t.eq(
        judge("8.1", &[aff("==>= 7.4, < 7.4.3, >= 8.0, < 8.2")]),
        Unknown,
        "judge two ranges in one list",
    );
    t.eq(
        cmp("1.1.1a", "1.1.1"),
        Greater,
        "vercmp letter release is newer",
    );
    t.eq(store("unit-80-iwd.link"), None, "store name: unit file");
    t.eq(
        kernel_judge(&[range("6.13-rc3", "*", Kind::Le)], "6.18.59"),
        (K::Unaffected, None),
        "kernel mainline fix named by an rc",
    );
    t.eq(
        store("polkit-1.pam"),
        None,
        "store name: config file is not a package",
    );
    t.eq(
        store("python3.13-urllib3-2.7.0"),
        some("python3.13-urllib3", "2.7.0", "out"),
        "store name python",
    );
    t.eq(
        store("glibc-2.42-103-bin"),
        some("glibc", "2.42-103", "bin"),
        "store name output",
    );
    t.eq(
        store("linux-6.18.59-modules"),
        some("linux", "6.18.59", "modules"),
        "store name kernel modules",
    );
    t.eq(
        store("webkitgtk-2.54.2+abi=6.0"),
        some("webkitgtk", "2.54.2", "out"),
        "store name abi suffix",
    );
    t.eq(
        store("vim-9.2.0541_fish-completions"),
        some("vim", "9.2.0541", "doc"),
        "store name completions",
    );
    t.eq(store("system-path"), None, "store name without version");
    t.eq(
        store("code-1.142.0-fhsenv-rootfs"),
        some("code", "1.142.0", "fhsenv"),
        "store name wrapper suffix",
    );
    t.eq(
        store("foo-3.0-rc1"),
        some("foo", "3.0-rc1", "out"),
        "store name keeps a pre-release marker",
    );
    t.eq(
        store("openssh-10.6p1"),
        some("openssh", "10.6p1", "out"),
        "store name openssh",
    );
    t.eq(
        store("brotli-1.2.1-dev"),
        some("brotli", "1.2.1", "dev"),
        "store name dev output is not a pre-release",
    );
    let kr = [
        range("0", "3.9", Kind::Lt),
        range("6.12.91", "6.12.*", Kind::Le),
        range("6.18.33", "6.18.*", Kind::Le),
        range("7.1", "*", Kind::Le),
    ];
    let s = |v: &str| Some(v.to_string());
    t.eq(
        kernel_judge(&kr, "6.18.59"),
        (K::Unaffected, s("6.18.33")),
        "kernel fixed in series",
    );
    t.eq(
        kernel_judge(&kr, "6.18.30"),
        (K::Affected, s("6.18.33")),
        "kernel before fix",
    );
    t.eq(
        kernel_judge(&kr, "6.17.9"),
        (K::Affected, None),
        "kernel series without a fix",
    );
    t.eq(
        kernel_judge(&kr, "7.2.1"),
        (K::Unaffected, None),
        "kernel past mainline fix",
    );
    t.eq(
        kernel_judge(&kr, "3.8.0"),
        (K::Unaffected, None),
        "kernel before the bug",
    );
    t.eq(
        kernel_judge(&[], "6.18.59"),
        (K::Unknown, None),
        "kernel no data",
    );
    t.eq(
        clean("a\u{1b}[31mb\u{202e}c\u{9b}d", 160),
        "a [31mb c d".to_string(),
        "clean strips controls",
    );
    t.eq(
        mal_hit("a malicious server could execute malicious code on the client"),
        false,
        "ordinary wording is not a backdoor",
    );
    t.eq(
        mal_hit("Malicious code was added to the upstream tarballs, a backdoor in liblzma"),
        true,
        "backdoor wording",
    );
    let mut m = crate::json::Map::new();
    m.insert("t".into(), "</script><img src=x onerror=1>&".into());
    t.eq(
        crate::report::json_for_html(&crate::json::Value::Object(m))
            .matches('<')
            .count(),
        0,
        "report data cannot close its script element",
    );
    if t.fails.is_empty() {
        return (vec!["selftest: ok".into()], 0);
    }
    let mut out = vec!["selftest: FAILURES".to_string()];
    out.extend(t.fails.into_iter().map(|f| format!("  {f}")));
    (out, 1)
}

#[cfg(test)]
mod tests {
    #[test]
    fn passes() {
        assert_eq!(super::selftest().1, 0, "{:?}", super::selftest().0);
    }
}
