//! seqnix: report a vulnerability only when it is a real threat to THIS
//! machine.
//!
//! Why it exists: a scanner that reports every match between an installed
//! name and a CVE database produces, on an ordinary NixOS desktop, some 350
//! CVEs, almost none of them actionable, and a report nobody reads is the
//! same as no report. This tool keeps the same raw inputs but only speaks
//! when all three hold: the package is installed, somebody is actually
//! exploiting the bug (CISA KEV, or a high EPSS score), and the version here
//! is affected. Everything else is recorded in a history you can open, but
//! it does not notify.
//!
//! Sources (all fetched anonymously, all matching is local, so the list of
//! installed packages never leaves the machine; the one exception to
//! "anonymously" is the optional wording classifier, see [`classifier`]):
//!
//! - Nixpkgs security tracker API: a human-confirmed mapping CVE -> nixpkgs
//!   attribute, plus the upstream version constraints.
//! - CISA KEV: what is exploited in the wild.
//! - EPSS: probability of exploitation in the next 30 days.
//! - kernel.org CVE records: the fixed version per stable series. Needed
//!   because name-based scanners do not see the kernel, and a pinned kernel
//!   is the one package an ordinary update does not move.
//! - The channel's packages.json: maps a tracker attribute to the store
//!   name, and says what version a fresh release ships, i.e. whether
//!   updating would help.
//! - CVE records from the CVE Program's API ([`records`]): for every
//!   tracker record that gives no range, whatever is installed, the
//!   project's own entry. The tracker copies a record's ranges once and
//!   drops `defaultStatus`, so a range the project added later never
//!   reaches it.
//! - With an update wait in the settings ([`delayed`]): the list of a
//!   channel's releases with their dates (the bucket behind
//!   releases.nixos.org) and the package list of the newest release at
//!   least N days old, to show what that release holds. It feeds the
//!   advice only as the target of a pin ([`pins`]).
//! - With a lock file in the settings ([`pins`]): the package list of the
//!   release each lock input is pinned to, found by its revision in the
//!   same list, once per release, to say which pin to move to which
//!   release. The requests depend on the lock only.
//! - The NVD, every 3 days ([`namematch`], the scan itself in the crate
//!   `nvdscan`): backstop for CVEs older than the tracker. The feeds are
//!   downloaded whole, and it matches by product NAME only, so it can never
//!   raise "critical" on its own. The setting `nvd` switches it off, its
//!   ranges included, and removes the copy.
//!
//! Three things this tool deliberately does not trust:
//!
//! - `branches.<x>.version` in the tracker is a snapshot of what the branch
//!   had when the issue was published, NOT "the affected version". Versions
//!   are judged against `affected_products[].version_constraints`, with a
//!   third answer "unknown" that is never treated as "unaffected".
//! - The GitHub issue state is not a fix status (issues stay open for months
//!   after the fix, and close as duplicates). It is shown as a dated hint
//!   only.
//! - Every text field from the feeds is attacker-influenced. Notifications
//!   carry only tool-generated text, terminal output is stripped of control
//!   and format characters, and the export leaves free text out unless
//!   asked.
//!
//! State lives in ~/.local/state/seqnix as plain JSON (no database to
//! corrupt or to tune for copy-on-write filesystems). Machine-specific names
//! (channels, the commands to suggest) come from a config file, see
//! [`config`].
//!
//! The first version of the tool was one Python file. A few comments still
//! say what the first version did, to explain an odd case: they are no
//! reference to compare with. "Python's `X`" names the semantics of
//! Python's own function or library that this code follows on purpose.

pub mod channels;
pub mod check;
pub mod classifier;
pub mod cli;
mod cli_text;
pub mod config;
pub mod delayed;
pub mod display;
pub mod epss;
pub mod findings;
pub mod hash;
pub mod http;
pub mod index;
pub mod inventory;
pub mod kernel;
pub mod kev;
pub mod matching;
pub mod namematch;
pub mod pins;
pub mod process;
pub mod records;
pub mod releases;
pub mod report;
pub mod selftest;
pub mod settings;
pub mod shared;
pub mod state;
pub mod store;
pub mod text;
pub mod time;
pub mod tracker;
pub mod tz;
pub mod version;
pub mod wording;

mod unicode_table;

/// The JSON reader and writer live in the name-match scan crate, which reads
/// the NVD with them; the tool uses the same module.
pub use nvdscan::json;

use std::fmt;

/// A source could not be looked at. Never the same thing as "found
/// nothing". The text is written by this tool, never taken from a feed or
/// from a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceError(pub String);

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SourceError {}
