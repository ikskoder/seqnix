//! Store path names: `/nix/store/<hash>-openssl-3.5.10-bin` to
//! (`openssl`, `3.5.10`, `bin`).

/// Store names that are not the package the tracker names.
pub const PNAME_ALIAS: [(&str, &str); 7] = [
    ("docker-runc", "runc"),
    ("docker-containerd", "containerd"),
    ("docker-tini", "tini"),
    ("electron-unwrapped", "electron"),
    ("firefox-unwrapped", "firefox"),
    ("chromium-unwrapped", "chromium"),
    ("thunderbird-unwrapped", "thunderbird"),
];

/// Outputs that hold no running program: documentation of a vulnerable
/// program is not a running program.
pub const AUX_OUTPUTS: [&str; 6] = ["man", "doc", "devdoc", "info", "debug", "installed-tests"];

/// File types that make a store name a file, not a package, when they end
/// what would be the version: `polkit-1.pam` is no polkit version 1.
const NON_PACKAGE_EXT: [&str; 42] = [
    "tar", "tgz", "zip", "patch", "diff", "pam", "service", "socket", "timer", "target", "mount",
    "conf", "json", "rules", "sh", "py", "xml", "desktop", "txt", "drv", "lock", "toml", "nix",
    "js", "css", "ttf", "otf", "png", "svg", "crate", "gem", "whl", "jar", "war", "bin", "iso",
    "cfg", "ini", "yaml", "yml", "html", "md",
];

const PRE_MARKERS: [&str; 5] = ["rc", "pre", "alpha", "beta", "preview"];

/// The name after `/nix/store/<32 characters>-`, or None.
pub fn store_name(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/nix/store/")?;
    let hash = rest.get(..32)?;
    if !hash
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    let name = rest.get(32..)?.strip_prefix('-')?;
    (!name.is_empty()).then_some(name)
}

/// `\.(tar(\.\w+)?|tgz|...)$`: the version ends in a file extension.
fn non_package_ext(version: &str) -> bool {
    if let Some((head, last)) = version.rsplit_once('.') {
        if NON_PACKAGE_EXT.contains(&last) {
            return true;
        }
        // ".tar.<word>": the part before the last dot ends in ".tar".
        if !last.is_empty() && last.chars().all(crate::text::is_word) && head.ends_with(".tar") {
            return true;
        }
    }
    false
}

/// `-([A-Za-z][A-Za-z0-9_]*)$`: the trailing `-word` and where it starts.
fn output_suffix(version: &str) -> Option<(usize, &str)> {
    let (head, word) = version.rsplit_once('-')?;
    let mut chars = word.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((head.len(), word))
}

fn pname_ok(p: &str) -> bool {
    let mut chars = p.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    p.len() <= 81
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '+' | '-')
        })
}

fn version_ok(v: &str) -> bool {
    (1..=60).contains(&v.len())
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '~'))
}

/// A parsed store name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreName {
    pub pname: String,
    pub version: String,
    pub output: String,
}

/// Store name to (pname, version, output), or None for what is not a
/// package.
///
/// Split as `builtins.parseDrvName` splits: at the first dash that is not
/// followed by a letter or another dash. Config files, units and source
/// archives are dropped, because a file called `polkit-1.pam` would otherwise
/// read as polkit version 1.
pub fn parse_store_name(name: &str) -> Option<StoreName> {
    if ["unit-", "etc-", "home-manager-", "hm_"]
        .iter()
        .any(|p| name.starts_with(p))
    {
        return None;
    }
    // ^(.+?)-([^A-Za-z\-].*)$ : the first "-" after at least one character
    // whose next character is neither an ASCII letter nor "-".
    let (pname, raw_version) = name.char_indices().skip(1).find_map(|(i, c)| {
        if c != '-' {
            return None;
        }
        let rest = name.get(i.checked_add(1)?..)?;
        let next = rest.chars().next()?;
        (!next.is_ascii_alphabetic() && next != '-').then(|| (name.get(..i), rest))
    })?;
    let pname = pname?.to_lowercase();
    if pname == "source" || non_package_ext(raw_version) || raw_version.contains('\n') {
        return None;
    }
    let mut output = "out".to_string();
    let mut version = raw_version.to_string();
    for shell in ["fish", "bash", "zsh"] {
        let suffix = format!("_{shell}-completions");
        if let Some(stripped) = version.strip_suffix(suffix.as_str()) {
            version = stripped.to_string();
            output = "doc".to_string();
            break;
        }
    }
    for _ in 0..4 {
        let Some((at, word)) = output_suffix(&version) else {
            break;
        };
        // "-dev" is always an output here, "-rc1" is part of the version.
        if PRE_MARKERS.contains(
            &word
                .to_lowercase()
                .trim_end_matches(|c: char| c.is_ascii_digit()),
        ) {
            break;
        }
        output = word.to_string();
        version.truncate(at);
    }
    if let Some((before, _)) = version.split_once('+') {
        version = before.to_string();
    }
    if !pname_ok(&pname) || !version_ok(&version) {
        return None;
    }
    Some(StoreName {
        pname,
        version,
        output,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str) -> Option<(String, String, String)> {
        parse_store_name(name).map(|s| (s.pname, s.version, s.output))
    }
    fn some(a: &str, b: &str, c: &str) -> Option<(String, String, String)> {
        Some((a.to_string(), b.to_string(), c.to_string()))
    }

    // The selftest cases of the first version, one for one.
    #[test]
    fn selftest_cases() {
        assert_eq!(p("unit-80-iwd.link"), None, "unit file");
        assert_eq!(p("polkit-1.pam"), None, "config file is not a package");
        assert_eq!(
            p("python3.13-urllib3-2.7.0"),
            some("python3.13-urllib3", "2.7.0", "out"),
            "python"
        );
        assert_eq!(
            p("glibc-2.42-103-bin"),
            some("glibc", "2.42-103", "bin"),
            "output"
        );
        assert_eq!(
            p("linux-6.18.59-modules"),
            some("linux", "6.18.59", "modules"),
            "kernel modules"
        );
        assert_eq!(
            p("webkitgtk-2.54.2+abi=6.0"),
            some("webkitgtk", "2.54.2", "out"),
            "abi suffix"
        );
        assert_eq!(
            p("vim-9.2.0541_fish-completions"),
            some("vim", "9.2.0541", "doc"),
            "completions"
        );
        assert_eq!(p("system-path"), None, "without version");
        assert_eq!(
            p("code-1.142.0-fhsenv-rootfs"),
            some("code", "1.142.0", "fhsenv"),
            "wrapper suffix"
        );
        assert_eq!(
            p("foo-3.0-rc1"),
            some("foo", "3.0-rc1", "out"),
            "keeps a pre-release marker"
        );
        assert_eq!(
            p("openssh-10.6p1"),
            some("openssh", "10.6p1", "out"),
            "openssh"
        );
        assert_eq!(
            p("brotli-1.2.1-dev"),
            some("brotli", "1.2.1", "dev"),
            "dev output is not a pre-release"
        );
    }

    #[test]
    fn store_paths() {
        assert_eq!(
            store_name("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-glibc-2.42"),
            Some("glibc-2.42")
        );
        assert_eq!(store_name("/nix/store/short-glibc"), None);
        assert_eq!(store_name("/tmp/x"), None);
    }
}
