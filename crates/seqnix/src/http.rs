//! Downloading the feeds, through curl: there is no TLS in the standard
//! library, and this project takes no code from other projects (README).
//!
//! What holds:
//!
//! - **No URL parsing.** Every address, the first and each redirect target,
//!   must be exactly `https://` + an allowed host + `/` followed only by
//!   plain characters ([`url_allowed`]). curl and any parser of ours read
//!   confusing addresses differently (`https://evil\@good/`), so none is
//!   accepted.
//! - **Redirects are followed here, never by curl** (no `-L`), each target
//!   checked again, at most [`MAX_HOPS`].
//! - **curl reads no settings of the user**: `-q` comes first (no
//!   `.curlrc`), and it runs with an empty environment plus the proxy and
//!   certificate variables only (no `SSLKEYLOGFILE`, `OPENSSL_CONF`,
//!   `ALL_PROXY`, `CURL_HOME`).
//! - **Error texts are the tool's own**, chosen by curl's exit code, never
//!   curl's message or anything the server sent.
//! - A wall-clock deadline for the whole download and a size limit, both
//!   enforced by curl and again by the tool.

use crate::SourceError;
use crate::json::{self, Value};
use crate::process::{Job, RunError, run_job};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const UA: &str = "seqnix/1";

/// A status and, for 200, the JSON body: what `get_json` answers.
pub type JsonAnswer = Result<(u16, Option<Value>), SourceError>;

/// Redirects are followed only to https on one of these hosts. The EPSS
/// and channel URLs both redirect, so redirects cannot simply be switched
/// off.
pub const ALLOWED_HOSTS: [&str; 9] = [
    "nvd.nist.gov",
    "cveawg.mitre.org",
    "tracker.security.nixos.org",
    "www.cisa.gov",
    "epss.empiricalsecurity.com",
    "git.kernel.org",
    "channels.nixos.org",
    "releases.nixos.org",
    // The list of releases with their dates (delayed.rs `sync_delayed`): the
    // bucket behind releases.nixos.org, which has no listing of its own.
    "nix-releases.s3.amazonaws.com",
];

/// urllib's limit.
pub const MAX_HOPS: usize = 10;

/// The variables curl gets from the tool's environment, when set.
const CURL_ENV: [&str; 7] = [
    "https_proxy",
    "HTTPS_PROXY",
    "no_proxy",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NIX_SSL_CERT_FILE",
];

/// Characters a path and query of the feeds use; nothing that changes
/// where a request goes (`@`, `\`, `#`, `:`) and no spaces.
fn path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._~%/?=&+-".contains(&b)
}

/// `https://<allowed host>/<plain characters>`, matched as a whole string.
pub fn url_allowed(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    ALLOWED_HOSTS.iter().any(|host| {
        rest.strip_prefix(host)
            .and_then(|r| r.strip_prefix('/'))
            .is_some_and(|path| path.bytes().all(path_char))
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resp {
    pub status: u16,
    pub data: Vec<u8>,
    /// The address after redirects.
    pub url: String,
    /// The server's `Last-Modified` of a 2xx answer, only when it reads as
    /// an HTTP date (letters, digits, space, `:` and `,`), else empty.
    pub last_modified: String,
    /// The server clock from the Date header.
    pub date: Option<crate::time::Timestamp>,
}

/// Only the characters of an HTTP date: what is sent back as
/// `If-Modified-Since` can never carry a line break or anything else.
pub fn is_http_date_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b' ' || b == b':' || b == b',')
}

/// What curl reported about one request, from its `--write-out`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub exit: i32,
    pub status: u16,
    pub location: String,
    /// The `Last-Modified` header, when the write-out asked for it.
    pub last_modified: String,
    /// The server clock from the Date header.
    pub date: Option<crate::time::Timestamp>,
}

/// The write-out `%{exitcode}\n%{http_code}\n%{redirect_url}\n`, with
/// `%header{last-modified}\n%header{date}\n` after it for a download, the only thing on
/// curl's error output with `-s` and without `-S`. Any other shape is a curl
/// that does not behave as this tool expects.
pub(crate) fn parse_report(stderr: &[u8]) -> Option<Report> {
    let text = std::str::from_utf8(stderr).ok()?;
    let mut lines = text.strip_suffix('\n')?.split('\n');
    let (Some(exit), Some(status), Some(location), modified, date, None) = (
        lines.next(),
        lines.next(),
        lines.next(),
        lines.next(),
        lines.next(),
        lines.next(),
    ) else {
        return None;
    };
    Some(Report {
        exit: exit.parse().ok()?,
        status: status.parse().ok()?,
        location: location.to_string(),
        date: date.and_then(|d| crate::time::parse_http_date(d.trim_end_matches('\r'))),
        last_modified: modified
            .map(|m| m.trim_end_matches('\r'))
            .filter(|m| is_http_date_text(m))
            .unwrap_or_default()
            .to_string(),
    })
}

/// The tool's own words for curl's exit codes (curl's man page, "EXIT
/// CODES").
fn exit_message(code: i32, total: Duration, max_bytes: u64) -> String {
    match code {
        5 | 6 => "network: the server's name could not be looked up".into(),
        7 => "network: could not connect to the server".into(),
        28 => format!("the response took longer than {} s", total.as_secs()),
        35 | 51 | 53 | 54 | 58 | 59 | 60 | 66 | 77 | 80 | 82 | 83 | 90 | 91 | 98 => {
            "network: the secure connection could not be set up".into()
        }
        16 | 18 | 52 | 55 | 56 | 92 | 95 => "the connection dropped".into(),
        63 => format!("the response is larger than {} MB", max_bytes >> 20),
        2 | 4 | 48 => "curl is too old for this tool (8.3 or newer is needed)".into(),
        _ => format!("network: curl failed with code {code}"),
    }
}

/// curl: `SEQNIX_CURL` (an absolute path the Nix package sets), else the
/// first `curl` on PATH.
pub(crate) fn curl_path() -> Result<PathBuf, SourceError> {
    crate::process::find_program("SEQNIX_CURL", "curl")
        .ok_or_else(|| SourceError("program curl not found".into()))
}

pub(crate) fn curl_env() -> Vec<(String, String)> {
    CURL_ENV
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
        .collect()
}

/// GET with a deadline for the whole download and a size cap. With
/// `body = false` only the address after redirects is wanted (HEAD).
pub fn http_get(
    url: &str,
    max_bytes: u64,
    total: Duration,
    accept: &str,
    body: bool,
) -> Result<Resp, SourceError> {
    http_get_since(url, max_bytes, total, accept, body, None)
}

/// [`http_get`], with `If-Modified-Since: <since>` (an HTTP date) when
/// given: a 304 answer says the copy of that time is still current.
pub fn http_get_since(
    url: &str,
    max_bytes: u64,
    total: Duration,
    accept: &str,
    body: bool,
    since: Option<&str>,
) -> Result<Resp, SourceError> {
    if std::env::var_os("SEQNIX_TEST_FIXTURES").is_some_and(|v| !v.is_empty()) {
        return fixture(url, since);
    }
    get_with(
        &curl_path()?,
        &curl_env(),
        url,
        Limits {
            max_bytes,
            total,
            accept,
            body,
            since,
        },
    )
}

/// What one download may take and asks for.
struct Limits<'a> {
    max_bytes: u64,
    total: Duration,
    accept: &'a str,
    body: bool,
    since: Option<&'a str>,
}

/// A response body read as JSON: (200, value), or (status, None) for any
/// other answer. Bytes that are not UTF-8 are replaced.
pub fn get_json(
    url: &str,
    max_bytes: u64,
    total: Duration,
) -> Result<(u16, Option<Value>), SourceError> {
    let r = http_get(url, max_bytes, total, "application/json", true)?;
    if r.status != 200 {
        return Ok((r.status, None));
    }
    json_body(&r.data).map(|v| (200, Some(v)))
}

pub(crate) fn json_body(data: &[u8]) -> Result<Value, SourceError> {
    json::parse_lossy(data).map_err(|e| match e.kind {
        json::ErrorKind::TooMany => SourceError("the answer is larger than this tool reads".into()),
        _ => SourceError(format!("the response is not valid JSON: {}", e.kind_text())),
    })
}

/// The download itself, with the curl and the environment to use.
fn get_with(
    curl: &Path,
    env: &[(String, String)],
    url: &str,
    limits: Limits<'_>,
) -> Result<Resp, SourceError> {
    let Limits {
        max_bytes,
        total,
        accept,
        body,
        since,
    } = limits;
    if !url_allowed(url) {
        return Err(SourceError(format!(
            "address is not on the allowed list: {}",
            crate::text::clean(url, 120)
        )));
    }
    let started = Instant::now();
    let curl = curl.to_string_lossy().into_owned();
    // A HEAD answer is headers only: a small cap, whatever `max_bytes` is.
    let cap = if body { max_bytes } else { 64 << 10 };
    // JSON is asked for compressed (gzip, deflate): the tracker's pages are
    // a tenth of their size that way, and so is the load on a volunteer-run
    // service. curl unpacks it, and the cap counts what comes out of curl,
    // so a small packed answer that unpacks to too much is refused as too
    // large. Only JSON: a server that marks a .gz file as gzip-encoded
    // would have it unpacked here and the tool's own gunzip fail.
    let compressed = body && accept == "application/json";
    let accept = format!("Accept: {accept}");
    // Only a date the tool wrote itself: no line break can reach curl.
    let since = since
        .filter(|s| is_http_date_text(s))
        .map(|s| format!("If-Modified-Since: {s}"));
    let mut current = url.to_string();
    for _ in 0..=MAX_HOPS {
        let left = total.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(SourceError(format!(
                "the response took longer than {} s",
                total.as_secs()
            )));
        }
        // curl stops itself a second before the tool would.
        let curl_secs = left.as_secs().saturating_sub(1).max(1).to_string();
        let filesize = cap.max(1).to_string();
        let mut args: Vec<&str> = vec![
            &curl,
            "-q",
            "-s",
            "--globoff",
            "--proto",
            "=https",
            "--http1.1",
            "--connect-timeout",
            "30",
            "--max-time",
            &curl_secs,
            "--user-agent",
            UA,
            "-H",
            &accept,
        ];
        if let Some(s) = &since {
            args.extend(["-H", s.as_str()]);
        }
        args.extend([
            "--write-out",
            "%{stderr}%{exitcode}\n%{http_code}\n%{redirect_url}\n%header{last-modified}\n%header{date}\n",
        ]);
        if compressed {
            args.push("--compressed");
        }
        if body {
            // Refused early when the server announces the size. Not for
            // HEAD, whose announced size is that of the body not fetched.
            args.extend(["--max-filesize", &filesize]);
        } else {
            args.extend(["--head", "--output", "/dev/null"]);
        }
        args.extend(["--url", &current]);
        let mut job = Job::new(&args, left.saturating_add(Duration::from_secs(2)));
        job.env = Some(env.to_vec());
        job.max_output = cap;
        let out = run_job(&job).map_err(|e| {
            SourceError(match e {
                RunError::NotFound => "program curl not found".into(),
                RunError::Timeout => format!("the response took longer than {} s", total.as_secs()),
                RunError::TooLarge => format!("the response is larger than {} MB", max_bytes >> 20),
                RunError::CannotStart | RunError::CannotWait => "curl could not be run".into(),
            })
        })?;
        let Some(report) = parse_report(&out.stderr) else {
            return Err(SourceError(
                "curl answered in a way this tool does not understand".into(),
            ));
        };
        if report.exit != 0 || out.code != 0 {
            return Err(SourceError(exit_message(
                if report.exit != 0 {
                    report.exit
                } else {
                    out.code
                },
                total,
                max_bytes,
            )));
        }
        let redirect = matches!(report.status, 301 | 302 | 303 | 307 | 308);
        if redirect && !report.location.is_empty() {
            if !url_allowed(&report.location) {
                return Err(SourceError(
                    "redirect to an address that is not allowed".into(),
                ));
            }
            current = report.location;
            continue;
        }
        // As urllib: any other answer than 2xx is an error status with no
        // body, reported under the address that was asked for.
        if !(200..300).contains(&report.status) {
            return Ok(Resp {
                status: report.status,
                data: Vec::new(),
                url: url.to_string(),
                last_modified: String::new(),
                date: None,
            });
        }
        return Ok(Resp {
            status: report.status,
            data: if body { out.stdout } else { Vec::new() },
            url: current,
            last_modified: report.last_modified,
            date: report.date,
        });
    }
    Err(SourceError("too many redirects".into()))
}

/// One newest-first list. Apply the filter before pagination, just as the
/// tracker does. A recorded event can be newer than the issue's updated_at.
fn tracker_fixture(dir: &Path, url: &str) -> Result<Resp, SourceError> {
    let query = url.split_once('?').map_or("", |(_, q)| q);
    let param = |key: &str| {
        query
            .split('&')
            .filter_map(|s| s.split_once('='))
            .find_map(|(k, v)| (k == key).then_some(v))
    };
    let status = |status| {
        Ok(Resp {
            status,
            url: url.into(),
            ..Resp::default()
        })
    };
    let Some(page) = param("page")
        .unwrap_or("1")
        .parse::<usize>()
        .ok()
        .filter(|p| *p > 0)
    else {
        return status(400);
    };
    let Some(size @ 1..=100) = param("page_size").unwrap_or("10").parse::<usize>().ok() else {
        return status(400);
    };
    let since = match param("changed_since") {
        None => None,
        Some(s) => {
            let s = s.replace("%3A", ":").replace("%2B", "+");
            if !s
                .get(11..)
                .is_some_and(|clock| clock.contains(['Z', '+', '-']))
            {
                return status(400);
            }
            let Some(t) = crate::time::parse_iso(&s) else {
                return status(400);
            };
            Some(t)
        }
    };
    if let Some(code) = std::fs::read_to_string(dir.join(format!("tracker-p{page}.status")))
        .ok()
        .and_then(|s| s.trim().parse().ok())
    {
        return status(code);
    }
    let raw = std::fs::read(dir.join("tracker.json"))
        .map_err(|_| SourceError("missing tracker fixture".into()))?;
    let Ok(Value::Array(mut list)) = json::parse(&raw) else {
        return Err(SourceError("invalid tracker fixture".into()));
    };
    if let Some(since) = since {
        list.retain(|it| {
            ["created_at", "updated_at", "event_at"].iter().any(|k| {
                it.get(k)
                    .and_then(Value::as_str)
                    .and_then(crate::time::parse_iso)
                    .is_some_and(|at| at >= since)
            })
        });
    }
    let start = page.saturating_sub(1).saturating_mul(size);
    if page > 1 && start >= list.len() {
        return status(404);
    }
    let mut data = json::Map::new();
    data.insert(
        "count".into(),
        i64::try_from(list.len()).unwrap_or(i64::MAX).into(),
    );
    data.insert(
        "results".into(),
        Value::Array(list.into_iter().skip(start).take(size).collect()),
    );
    let date = std::fs::read_to_string(dir.join(format!("tracker-p{page}.date")))
        .or_else(|_| std::fs::read_to_string(dir.join("tracker.date")))
        .ok()
        .and_then(|s| crate::time::parse_http_date(s.trim()));
    Ok(Resp {
        status: 200,
        data: json::dump(&Value::Object(data), json::COMPACT).into_bytes(),
        date,
        url: url.into(),
        ..Resp::default()
    })
}

/// Test hook: with `SEQNIX_TEST_FIXTURES` every source is served from that
/// directory instead of the network.
fn fixture(url: &str, since: Option<&str>) -> Result<Resp, SourceError> {
    let dir = PathBuf::from(std::env::var_os("SEQNIX_TEST_FIXTURES").unwrap_or_default());
    // Every address asked for, in order, in `requests.log`: a scenario
    // counts the downloads.
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("requests.log"))
    {
        use std::io::Write;
        let _ = writeln!(f, "{url}");
    }
    // A test says "not changed since" with `<name>.304`, and every request
    // with a date is logged in `since.log`.
    let not_modified = |name: &str| -> bool {
        let Some(s) = since else { return false };
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("since.log"))
        {
            use std::io::Write;
            let _ = writeln!(f, "{name} {s}");
        }
        dir.join(format!("{name}.304")).exists()
    };
    if url.contains("tracker.security") {
        return tracker_fixture(&dir, url);
    }
    let mut final_url = url.to_string();
    let name = if url.contains("cisa.gov") {
        "kev.json".into()
    } else if url.contains("epss") {
        // A test moves the scores to a dated file by writing its name.
        if let Ok(n) = std::fs::read_to_string(dir.join("epss.name")) {
            final_url = format!(
                "https://epss.empiricalsecurity.com/{}",
                n.trim_matches(|c: char| c.is_whitespace())
            );
        }
        "epss.csv.gz".into()
    } else if url.contains("nvd.nist.gov") {
        format!("nvd-{}", url.rsplit('/').next().unwrap_or_default())
    } else if let Some(id) = url.strip_prefix(crate::records::RECORD_URL) {
        format!("cve-{id}.json")
    } else if url.contains("git.kernel.org") {
        format!("kernel-{}", url.rsplit('/').next().unwrap_or_default())
    } else if url.contains("nix-releases.s3.amazonaws.com") {
        // The first page of the release list, then one file per marker.
        match url.split_once("&marker=") {
            None => "releases-list.xml".into(),
            Some((_, m)) => format!(
                "releases-list-{}.xml",
                m.trim_end_matches("%2F")
                    .rsplit("%2F")
                    .next()
                    .unwrap_or_default()
            ),
        }
    } else if let Some(rest) = url
        .strip_prefix("https://releases.nixos.org/")
        .and_then(|r| r.strip_suffix("/packages.json.br"))
    {
        // The index of one release, by its name; a release a channel of the
        // fixtures led to (below) is that channel's index.
        let release = rest.rsplit('/').next().unwrap_or_default();
        let br = format!("pkg-release-{release}.json.br");
        let own = |name: &str| dir.join(name).exists().then(|| name.to_string());
        let channel = || {
            let ch = release
                .strip_suffix("-fixture")
                .map(str::to_string)
                .or_else(|| {
                    std::fs::read_dir(&dir).ok()?.flatten().find_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        let ch = name
                            .strip_prefix("pkg-")?
                            .strip_suffix(".release")?
                            .to_string();
                        let text = std::fs::read_to_string(e.path()).ok()?;
                        (text.trim() == release).then_some(ch)
                    })
                })?;
            own(&format!("pkg-{ch}.json.br")).or_else(|| own(&format!("pkg-{ch}.json")))
        };
        own(&br)
            .or_else(|| own(&format!("pkg-release-{release}.json")))
            .or_else(|| rest.starts_with("fixture/").then(channel).flatten())
            .unwrap_or_else(|| format!("pkg-release-{release}.json"))
    } else if url.contains("channels.nixos.org") {
        let ch = url.split('/').nth(3).unwrap_or_default();
        let br = format!("pkg-{ch}.json.br");
        let name = if dir.join(&br).exists() {
            br
        } else {
            format!("pkg-{ch}.json")
        };
        // A test moves the channel to a new release by writing its name.
        let release = std::fs::read_to_string(dir.join(format!("pkg-{ch}.release")))
            .map(|s| s.trim_matches(|c: char| c.is_whitespace()).to_string())
            .unwrap_or_else(|_| format!("{ch}-fixture"));
        final_url = format!("https://releases.nixos.org/fixture/{release}/packages.json.br");
        name
    } else {
        return Err(SourceError(format!("no fixture for {url}")));
    };
    // A test makes a source answer with another status by `<name>.status`.
    if let Some(status) = std::fs::read_to_string(dir.join(format!("{name}.status")))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
    {
        return Ok(Resp {
            status,
            url: final_url,
            ..Resp::default()
        });
    }
    if not_modified(&name) {
        return Ok(Resp {
            status: 304,
            url: final_url,
            ..Resp::default()
        });
    }
    let path = dir.join(&name);
    if !path.exists() {
        if ["kernel-", "pkg-", "nvd-", "cve-", "releases-"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            return Ok(Resp {
                status: 404,
                url: final_url,
                ..Resp::default()
            });
        }
        return Err(SourceError(format!("fixture {name} is missing")));
    }
    let data =
        std::fs::read(&path).map_err(|_| SourceError(format!("fixture {name} cannot be read")))?;
    // The file's time as the server's Last-Modified.
    let last_modified = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_micros()).ok())
        .and_then(|us| crate::time::http_date(crate::time::Timestamp(us)))
        .unwrap_or_default();
    Ok(Resp {
        status: 200,
        data,
        url: final_url,
        last_modified,
        date: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tracker_requires_a_zone() {
        let url = "https://tracker.security.nixos.org/api/v1/issues?changed_since=2026-12-13T12%3A30%3A00";
        assert_eq!(
            tracker_fixture(Path::new("."), url).map(|r| r.status),
            Ok(400)
        );
        assert!(url_allowed(&format!("{url}Z")));
    }

    #[test]
    fn addresses() {
        for ok in [
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://tracker.security.nixos.org/api/v1/issues?expand=suggestions&page=2",
            "https://releases.nixos.org/nixos/26.05/nixos-26.05.13936.ac588ef1c914/packages.json.br",
            "https://git.kernel.org/",
        ] {
            assert!(url_allowed(ok), "{ok}");
        }
        // The confusions curl was seen to resolve to another host, and
        // everything else that is not exactly an allowed host.
        for bad in [
            "http://www.cisa.gov/x",
            "https://www.cisa.gov",
            "https://www.cisa.gov.evil.example/x",
            "https://www.cisa.gov./x",
            "https://www.cisa.gov:443/x",
            "https://www.cisa.gov:8080\\@evil.example/x",
            "https://evil.example\\@www.cisa.gov/x",
            "https://www.cisa.gov@evil.example/x",
            "https://user@www.cisa.gov/x",
            "https://evil.example#@www.cisa.gov/x",
            "https://www.cisa.gov/x#frag",
            "https://www.cisa.gov/x y",
            "https://www.cisa.gov/x\n",
            "https://WWW.CISA.GOV/x",
            "https://www.ci%73a.gov/x",
            "HTTPS://www.cisa.gov/x",
            "",
        ] {
            assert!(!url_allowed(bad), "{bad:?}");
        }
    }

    #[test]
    fn reports() {
        assert_eq!(
            parse_report(b"0\n302\nhttps://releases.nixos.org/x\n"),
            Some(Report {
                exit: 0,
                status: 302,
                location: "https://releases.nixos.org/x".into(),
                last_modified: String::new(),
                date: None,
            })
        );
        assert_eq!(
            parse_report(b"6\n000\n\n"),
            Some(Report {
                exit: 6,
                status: 0,
                location: String::new(),
                last_modified: String::new(),
                date: None,
            })
        );
        assert_eq!(
            parse_report(b"0\n200\n\nThu, 28 Nov 2126 13:30:35 GMT\r\n").map(|r| r.last_modified),
            Some("Thu, 28 Nov 2126 13:30:35 GMT".into())
        );
        assert_eq!(
            parse_report(b"0\n200\n\nX-Evil: 1\n").map(|r| r.last_modified),
            Some(String::new()),
            "only the characters of a date are kept"
        );
        assert_eq!(
            parse_report(b"0\n200\n\n\nSun, 15 Dec 2126 15:10:00 GMT\n").and_then(|r| r.date),
            crate::time::parse_iso("2126-12-15T15:10:00Z")
        );
        assert_eq!(parse_report(b"0\n200\n\nx\ny\nz\n"), None);
        assert_eq!(parse_report(b"curl: (6) bad\n6\n000\n\n"), None);
        assert_eq!(parse_report(b"0\n200\n"), None);
        assert_eq!(parse_report(b""), None);
    }

    /// A stand-in curl: answers by the last argument (the URL) from a table
    /// in its own script.
    ///
    /// Written by a child process, never by this one: a file this process
    /// holds open for writing is inherited by every child another test
    /// starts in the meantime, and running it then fails with "text file
    /// busy" (one run in seven did).
    fn stub(name: &str, script: &str) -> PathBuf {
        let base = std::env::var_os("TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("seqnix-http-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join(name);
        let ps = p.to_string_lossy().into_owned();
        let args = [
            "/bin/sh",
            "-c",
            "cat > \"$1\" && chmod 755 \"$1\"",
            "sh",
            ps.as_str(),
        ];
        let mut job = Job::new(&args, S);
        job.input = Some(std::sync::Arc::new(
            format!("#!/bin/sh\n{script}\n").into_bytes(),
        ));
        assert_eq!(run_job(&job).map(|o| o.code), Ok(0));
        p
    }

    const S: Duration = Duration::from_secs(10);

    fn get(curl: &Path, url: &str, body: bool) -> Result<Resp, SourceError> {
        let path = vec![(
            "PATH".to_string(),
            std::env::var("PATH").unwrap_or_default(),
        )];
        get_with(
            curl,
            &path,
            url,
            Limits {
                max_bytes: 1000,
                total: S,
                accept: "*/*",
                body,
                since: None,
            },
        )
    }

    #[test]
    fn hops() {
        let curl = stub(
            "hops",
            r#"for a; do u="$a"; done
case "$u" in
  https://channels.nixos.org/a) printf 'moved'; printf '0\n302\nhttps://releases.nixos.org/b\n' >&2 ;;
  https://releases.nixos.org/b) printf 'data'; printf '0\n200\n\n' >&2 ;;
  https://channels.nixos.org/evil) printf '0\n301\nhttps://evil.example/\n' >&2 ;;
  https://channels.nixos.org/loop) printf '0\n302\nhttps://channels.nixos.org/loop\n' >&2 ;;
  https://channels.nixos.org/gone) printf 'nope'; printf '0\n404\n\n' >&2 ;;
  https://channels.nixos.org/nolocation) printf '0\n302\n\n' >&2 ;;
  https://channels.nixos.org/tls) printf '60\n000\n\n' >&2; exit 60 ;;
  https://channels.nixos.org/chatty) echo 'curl: (6) Could not resolve host: evil' >&2; exit 6 ;;
  https://channels.nixos.org/big) head -c 5000 /dev/zero; printf '0\n200\n\n' >&2 ;;
esac"#,
        );
        assert_eq!(
            get(&curl, "https://channels.nixos.org/a", true),
            Ok(Resp {
                status: 200,
                data: b"data".to_vec(),
                url: "https://releases.nixos.org/b".into(),
                last_modified: String::new(),
                date: None,
            })
        );
        assert_eq!(
            get(&curl, "https://channels.nixos.org/evil", true),
            Err(SourceError(
                "redirect to an address that is not allowed".into()
            ))
        );
        assert_eq!(
            get(&curl, "https://channels.nixos.org/loop", true),
            Err(SourceError("too many redirects".into()))
        );
        assert_eq!(
            get(&curl, "https://channels.nixos.org/gone", true).map(|r| (r.status, r.data)),
            Ok((404, Vec::new()))
        );
        assert_eq!(
            get(&curl, "https://channels.nixos.org/nolocation", true).map(|r| r.status),
            Ok(302)
        );
        assert_eq!(
            get(&curl, "https://channels.nixos.org/tls", true),
            Err(SourceError(
                "network: the secure connection could not be set up".into()
            ))
        );
        // curl's own text on its error output is never passed on.
        assert_eq!(
            get(&curl, "https://channels.nixos.org/chatty", true),
            Err(SourceError(
                "curl answered in a way this tool does not understand".into()
            ))
        );
        assert_eq!(
            get(&curl, "https://channels.nixos.org/big", true),
            Err(SourceError("the response is larger than 0 MB".into()))
        );
        assert_eq!(
            get(&curl, "https://evil.example/", true),
            Err(SourceError(
                "address is not on the allowed list: https://evil.example/".into()
            ))
        );
    }

    #[test]
    fn arguments_and_environment() {
        // The stub writes what it was given into a file next to it, and
        // answers 200.
        let curl = stub(
            "args",
            r#"out="$(dirname "$0")/args.$$"; printf '%s\n' "$@" > "$out"; env | sed 's/^/ENV /' >> "$out"; printf '%s' "$out"; printf '0\n200\n\n' >&2"#,
        );
        let seen_as = |body: bool, env: &[(String, String)], accept: &str| -> String {
            let r = get_with(
                &curl,
                env,
                "https://git.kernel.org/x",
                Limits {
                    max_bytes: 1 << 20,
                    total: S,
                    accept,
                    body,
                    since: None,
                },
            );
            // With a body the stub's answer names the file; for HEAD it is
            // the only file of this run.
            let name = r.map(|r| r.data).unwrap_or_default();
            let path = if body {
                PathBuf::from(String::from_utf8(name).unwrap_or_default())
            } else {
                let dir = curl.parent().map(Path::to_path_buf).unwrap_or_default();
                std::fs::read_dir(&dir)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path())
                    .find(|p| p.to_string_lossy().contains("/args."))
                    .unwrap_or_default()
            };
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let _ = std::fs::remove_file(&path);
            text
        };
        let seen = |body: bool, env: &[(String, String)]| -> String { seen_as(body, env, "*/*") };
        let env = vec![
            (
                "PATH".to_string(),
                std::env::var("PATH").unwrap_or_default(),
            ),
            ("https_proxy".to_string(), "http://proxy:3128".to_string()),
        ];
        let text = seen(true, &env);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.first(), Some(&"-q"), "-q must come first: {text}");
        assert!(!lines.contains(&"-L") && !lines.contains(&"--location"));
        assert!(lines.contains(&"--globoff") && lines.contains(&"=https"));
        assert!(lines.contains(&"--max-filesize") && !lines.contains(&"--head"));
        // Only JSON is asked for packed: a .gz file must reach the tool as it is.
        assert!(!lines.contains(&"--compressed"), "{text}");
        let json = seen_as(true, &env, "application/json");
        assert!(json.lines().any(|l| l == "--compressed"), "{json}");
        assert!(
            !seen_as(false, &env, "application/json")
                .lines()
                .any(|l| l == "--compressed")
        );
        assert!(lines.contains(&"ENV https_proxy=http://proxy:3128"));
        assert!(!lines.iter().any(|l| l.starts_with("ENV HOME=")), "{text}");
        // HEAD announces the size of the body it does not fetch: no limit
        // on it, and the headers go nowhere.
        let text = seen(false, &env);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.contains(&"--head"), "{text}");
        assert!(!lines.contains(&"--max-filesize"), "{text}");
    }
}
