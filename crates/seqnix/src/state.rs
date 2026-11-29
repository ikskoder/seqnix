//! Where state and cache live, and reading and writing their JSON files.

use crate::SourceError;
use crate::json::{self, COMPACT, Value};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The home directory: `HOME`, else the password database (as Python's
/// `expanduser` does).
pub fn home() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

/// The first non-empty of `vars` (its first `:`-separated entry, as systemd
/// may list several), else `<$xdg or home/fallback>/seqnix`.
fn dir_from(vars: [&str; 2], xdg: &str, fallback: &str) -> PathBuf {
    for var in vars {
        if let Some(v) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let v = v.to_string_lossy().into_owned();
            return PathBuf::from(v.split(':').next().unwrap_or_default());
        }
    }
    let base = std::env::var_os(xdg)
        .filter(|v| !v.is_empty())
        .map_or_else(|| home().join(fallback), PathBuf::from);
    base.join("seqnix")
}

pub fn state_dir() -> PathBuf {
    dir_from(
        ["SEQNIX_STATE", "STATE_DIRECTORY"],
        "XDG_STATE_HOME",
        ".local/state",
    )
}

pub fn cache_dir() -> PathBuf {
    dir_from(
        ["SEQNIX_CACHE", "CACHE_DIRECTORY"],
        "XDG_CACHE_HOME",
        ".cache",
    )
}

pub fn spath(name: &str) -> PathBuf {
    state_dir().join(name)
}

/// Running as the one check of a NixOS machine (the system service sets
/// `SEQNIX_ROLE=service`): it notifies nobody, builds no report, and makes
/// the files every user reads ([`SHARED_FILES`]) readable for them.
pub fn is_service() -> bool {
    std::env::var_os("SEQNIX_ROLE").is_some_and(|v| v == "service")
}

/// For a user of the NixOS module, the state the system service writes
/// (`SEQNIX_SHARED_STATE`, set by the package's wrapper there): the check's
/// results are read from it, the user's own files (ignores, what was told,
/// the pages) stay in the user's state directory. None otherwise, and in
/// the service itself.
pub fn shared_dir() -> Option<PathBuf> {
    if is_service() {
        return None;
    }
    std::env::var_os("SEQNIX_SHARED_STATE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// A file the check writes: the system service's copy for a user of the
/// NixOS module, else the user's own.
pub fn checked_path(name: &str) -> PathBuf {
    shared_dir().map_or_else(|| spath(name), |d| d.join(name))
}

/// What the system service writes for every user to read. Everything else
/// it keeps (the tracker copy, the lock, the classifier's answers) stays
/// private: a lock any user could open would let one hold off the check.
pub const SHARED_FILES: [&str; 3] = ["status.json", "findings.json", "service-result"];

pub fn cpath(name: &str) -> PathBuf {
    cache_dir().join(name)
}

/// Larger than any state file the tool writes (the tracker copy is a few
/// MB; the package indexes are files of their own, `releases.rs`, and a
/// downloaded one is read piece by piece).
pub const MAX_STATE_BYTES: u64 = 256 << 20;

/// A state file. A missing file is `default`; one that cannot be read, is
/// not JSON or is not an object is an error: a cached copy that cannot be
/// read is not an empty copy.
pub fn load_json(path: &Path, default: Value) -> Result<Value, SourceError> {
    let shown = path.display();
    let bytes = match read_capped(path, MAX_STATE_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(default),
        Err(e) => {
            return Err(SourceError(format!(
                "cannot read {shown}: {}",
                py_os_error(&e, path)
            )));
        }
    };
    let data = json::parse(&bytes).map_err(|e| SourceError(format!("cannot read {shown}: {e}")))?;
    if !matches!(data, Value::Object(_)) {
        return Err(SourceError(format!(
            "{shown}: expected an object, found {}",
            data.type_name()
        )));
    }
    Ok(data)
}

/// The text of an OS error without Rust's " (os error N)": Python's
/// `strerror`.
pub fn os_error_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(at) if e.raw_os_error().is_some() => s.get(..at).unwrap_or(&s).to_string(),
        _ => s,
    }
}

/// An OS error about a file as Python words it: `[Errno 13] Permission
/// denied: '/path'`. Other errors in this tool's words.
pub fn py_os_error(e: &std::io::Error, path: &Path) -> String {
    match e.raw_os_error() {
        Some(n) => format!(
            "[Errno {n}] {}: {}",
            os_error_text(e),
            crate::text::py_repr(&path.to_string_lossy())
        ),
        None => e.to_string(),
    }
}

/// At most `max` bytes of a file; more is an error.
pub fn read_capped(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let f = fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(max.saturating_add(1)).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max {
        return Err(std::io::Error::other(format!(
            "larger than {} MB",
            max >> 20
        )));
    }
    Ok(buf)
}

/// Atomic replace, so a reader never sees half a file and a crash keeps
/// the old one. The directory is made private, the file is 0600, except
/// the [`SHARED_FILES`] of the system service (0644).
pub fn save_json(path: &Path, v: &Value) -> std::io::Result<()> {
    save_bytes(path, json::dump(v, COMPACT).as_bytes())
}

/// [`save_json`] for bytes already made.
pub fn save_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let shared = is_service()
        && path
            .file_name()
            .is_some_and(|n| SHARED_FILES.iter().any(|s| n == *s));
    let mode = if shared { 0o644 } else { 0o600 };
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::Map;

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::var_os("TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let d = base.join(format!("seqnix-state-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn round_trip_and_refusals() -> std::io::Result<()> {
        let d = scratch("rt");
        let p = d.join("sub/x.json");
        let mut m = Map::new();
        m.insert("k".into(), Value::from("\u{e9}"));
        save_json(&p, &Value::Object(m.clone()))?;
        assert_eq!(load_json(&p, Value::Null), Ok(Value::Object(m)));
        assert_eq!(fs::metadata(&p)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(d.join("sub"))?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            load_json(&d.join("none.json"), Value::Null),
            Ok(Value::Null)
        );
        fs::write(&p, b"[1]")?;
        assert!(
            load_json(&p, Value::Null)
                .is_err_and(|e| e.0.ends_with("expected an object, found list"))
        );
        fs::write(&p, b"{")?;
        assert!(load_json(&p, Value::Null).is_err());
        fs::remove_dir_all(&d)
    }
}
