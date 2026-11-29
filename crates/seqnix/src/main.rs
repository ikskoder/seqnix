//! The command line: every subcommand, read by `cli.rs`, and the exit
//! codes: 2 for a state that cannot be read (on stderr), what each command
//! returns otherwise. A reader that went away (`seqnix list | head -1`)
//! ends a command with exit code 0. `check` goes on to the end with a
//! closed output. A defect (a panic) in a command ends it with what it
//! printed so far and exit code 1. Output that cannot be written for
//! another reason is one line on stderr, exit code 1.

use seqnix::check::{CheckArgs, Hooks, NameMatchMode, check};
use seqnix::cli::{Cli, Namespace, parse};
use seqnix::config::{config_path, read_config};
use seqnix::display::{self, ExportArgs, Filter, IgnoreArgs, View};
use seqnix::findings::notify_send;
use seqnix::json::Value;
use seqnix::namematch::{SCAN_MINUTES, Scan, default_nix_store, get_feed, run_scan};
use seqnix::report::{ReportError, html, write_report};
use seqnix::state::{cpath, load_json, spath};
use seqnix::time::{Timestamp, parse_iso};
use std::io::{IsTerminal, Write};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::sync::atomic::Ordering::SeqCst;

/// The command running, for the panic message.
static COMMAND: OnceLock<String> = OnceLock::new();

/// The lines of the running steps, drawn below the printed lines (empty
/// when the output is no terminal).
static LIVE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn live_lines() -> std::sync::MutexGuard<'static, Vec<String>> {
    LIVE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Takes away the running steps' lines: the cursor goes up over them and
/// the screen below is cleared.
fn erase(o: &mut impl Write, drawn: &[String]) {
    if !drawn.is_empty() {
        let _ = write!(o, "\x1b[{}A\r\x1b[J", drawn.len());
    }
}

/// Lines for the terminal during a check, above the running steps' lines.
/// A reader that went away is no reason to stop a check, so write errors
/// are ignored.
fn say(line: &str) {
    let drawn = live_lines();
    let mut o = std::io::stdout().lock();
    erase(&mut o, &drawn);
    let _ = writeln!(o, "{line}");
    for l in drawn.iter() {
        let _ = writeln!(o, "{l}");
    }
    let _ = o.flush();
}

/// Draws what the running steps are doing, in place of what was drawn
/// before (each line cut to 80 characters by the check, so none wraps).
fn live(lines: &[String]) {
    let mut drawn = live_lines();
    let mut o = std::io::stdout().lock();
    erase(&mut o, &drawn);
    for l in lines {
        let _ = writeln!(o, "{l}");
    }
    let _ = o.flush();
    *drawn = lines.to_vec();
}

fn set(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// `SEQNIX_TEST_NOW`, a test hook of this port only: the time a test runs
/// at, so that two tools can be compared on the same day.
fn clock() -> Timestamp {
    std::env::var("SEQNIX_TEST_NOW")
        .ok()
        .and_then(|s| parse_iso(&s))
        .unwrap_or_else(Timestamp::now)
}

fn view() -> View<'static> {
    View {
        now: clock(),
        zone: seqnix::tz::local(),
        color: std::io::stdout().is_terminal() && !set("NO_COLOR"),
        out: String::new(),
    }
}

/// What a command printed, then its exit code. A closed pipe is exit 0.
fn finish(out: &str, code: i32) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "seqnix: the output could not be written ({})",
                seqnix::state::os_error_text(&e)
            );
            ExitCode::from(1)
        }
    }
}

fn filter(ns: &Namespace) -> Filter {
    Filter {
        ids: ns.list("ids").to_vec(),
        all: ns.flag("all"),
        // The parser lets only the four shown words through; the filter
        // holds the level id. A word without an id (there is none) would
        // filter as the strictest level, never as "show everything".
        level: ns.text("level").map(|w| {
            seqnix::findings::level_id(w)
                .unwrap_or("critical")
                .to_string()
        }),
        state: ns.text("state").map(str::to_string),
        since: ns.text("since").map(str::to_string),
    }
}

/// The report after a check: its failure (or a defect in it) is one line on
/// stderr, the check result stands without it.
fn report_after_check(now: Timestamp) {
    seqnix::check::CONTAINED.store(true, SeqCst);
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        write_report(now, seqnix::tz::local())
    }));
    seqnix::check::CONTAINED.store(false, SeqCst);
    let problem = match built {
        Ok(Ok(_)) => return,
        Ok(Err(e)) => e.to_string(),
        Err(_) => "a defect in this tool".to_string(),
    };
    let _ = writeln!(
        std::io::stderr(),
        "seqnix: the report was not built ({problem})"
    );
}

fn run_check(ns: &Namespace, started: std::time::Instant) -> ExitCode {
    let args = CheckArgs {
        only_if_due: ns.flag("only_if_due"),
        quiet: ns.flag("quiet"),
        name_match: match ns.text("name_match") {
            Some("now") => NameMatchMode::Now,
            Some("skip") => NameMatchMode::Skip,
            _ => NameMatchMode::Auto,
        },
        backfill_days: ns
            .int("backfill_days")
            .unwrap_or(seqnix::check::BACKFILL_DAYS),
    };
    let no_notify = ns.flag("no_notify");
    let config = || read_config(config_path().as_deref());
    let mut notify = notify_send(no_notify || set("SEQNIX_NO_NOTIFY"));
    let mut name_match = |resolved: &std::collections::BTreeMap<String, String>,
                          progress: &mut dyn FnMut(&str)| {
        let kev = load_json(&spath("kev.json"), Value::Null).unwrap_or(Value::Null);
        let fixtures = set("SEQNIX_TEST_FIXTURES");
        let mut pause = |d: std::time::Duration| {
            if !fixtures {
                std::thread::sleep(d);
            }
        };
        let mut get = get_feed;
        // 20 minutes for the scan, and in any case done 40 minutes after
        // the check began (the unit stops it at 45).
        let now = std::time::Instant::now();
        let scan_end = now.checked_add(std::time::Duration::from_secs(SCAN_MINUTES * 60));
        let run_end = started.checked_add(std::time::Duration::from_secs(40 * 60));
        let until = scan_end.min(run_end).unwrap_or(now);
        let mut scan = Scan {
            until,
            now: clock(),
            cache: cpath("nvd"),
            kev: &kev,
            get: &mut get,
            plain_json: fixtures,
            nix_store: default_nix_store(),
            test_drvs: std::env::var_os("SEQNIX_TEST_DERIVATIONS")
                .filter(|v| !v.is_empty())
                .map(std::path::PathBuf::from),
            min_with_products: if fixtures { 1 } else { 10_000 },
            pause: &mut pause,
            progress,
        };
        run_scan(resolved, &mut scan)
    };
    let service = seqnix::classifier::Service::from_env();
    let mut wording = |issues: &seqnix::json::Map,
                       cl: &seqnix::config::Classifier,
                       cache: &mut seqnix::json::Map,
                       now: Timestamp,
                       whole: bool| {
        seqnix::classifier::sync_wording(issues, cl, cache, now, whole, &mut |key, text, secs| {
            seqnix::classifier::classify_text(&service, cl, key, text, secs)
        })
    };
    let mut pause = std::thread::sleep;
    let mut out = say;
    let mut draw = live;
    let mut hooks = Hooks {
        clock: &clock,
        config: &config,
        notify: &mut notify,
        name_match: &mut name_match,
        wording: &mut wording,
        pause: &mut pause,
        out: &mut out,
        color: std::io::stdout().is_terminal() && !set("NO_COLOR"),
        live: if std::io::stdout().is_terminal() {
            Some(&mut draw)
        } else {
            None
        },
    };
    let outcome = check(&args, &mut hooks);
    if let Some(problem) = &outcome.problem {
        let _ = writeln!(std::io::stderr(), "seqnix: {problem}");
    }
    if outcome.ran && !seqnix::state::is_service() {
        // Under the lock: no other check starts until the report is built.
        // The system service builds none: each user's own is built by
        // `seqnix deliver`.
        report_after_check(clock());
    }
    if outcome.ran && !args.quiet {
        say("");
        // The check is done: a defect in the status display costs only the
        // display.
        let mut v = view();
        seqnix::check::CONTAINED.store(true, SeqCst);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            display::print_status(&mut v, true)
        }));
        seqnix::check::CONTAINED.store(false, SeqCst);
        let _ = std::io::stdout().write_all(v.out.as_bytes());
    }
    drop(outcome.lock);
    ExitCode::from(u8::try_from(outcome.code).unwrap_or(1))
}

fn main() -> ExitCode {
    // The standard message may quote the text that caused it, which can be
    // feed text: say only that it happened.
    std::panic::set_hook(Box::new(|_| {
        let cmd = COMMAND.get().map_or("", String::as_str);
        let msg = if seqnix::check::CONTAINED.load(SeqCst) {
            if cmd == "check" {
                "seqnix: a defect in the tool stopped one step, the rest goes on"
            } else {
                "seqnix: a defect in the tool stopped building the report, the rest goes on"
            }
        } else if cmd == "check" {
            "seqnix: a defect in the tool stopped the check"
        } else {
            "seqnix: a defect in the tool stopped this command"
        };
        let _ = writeln!(std::io::stderr(), "{msg}");
    }));
    let started = std::time::Instant::now();
    // An argument that is not UTF-8 is read with replacement characters.
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let ns = match parse(&argv) {
        Cli::Run(ns) => ns,
        Cli::Exit { code, out, err } => {
            let _ = std::io::stderr().write_all(err.as_bytes());
            return finish(&out, i32::from(code));
        }
    };
    let cmd = ns.cmd().unwrap_or("status").to_string();
    let _ = COMMAND.set(cmd.clone());
    if cmd == "check" {
        return run_check(&ns, started);
    }
    let mut v = view();
    // A defect in a command: what it printed so far, then exit code 1 (the
    // panic hook has said what happened).
    let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_display(&cmd, &ns, &mut v)
    })) {
        Ok(r) => r,
        Err(_) => return finish(&v.out, 1),
    };
    match result {
        Ok(code) => finish(&v.out, code),
        Err(e) => {
            let done = finish(&v.out, 2);
            let _ = writeln!(std::io::stderr(), "seqnix: {e}");
            if v.out.is_empty() {
                ExitCode::from(2)
            } else {
                done
            }
        }
    }
}

fn run_display(cmd: &str, ns: &Namespace, v: &mut View) -> Result<i32, seqnix::SourceError> {
    match cmd {
        "status" => Ok(display::print_status(v, false)),
        "brief" => Ok(display::brief(v)),
        "list" => display::list(v, &filter(ns)),
        "show" => display::show(v, ns.text("id").unwrap_or_default()),
        "export" => display::export(
            v,
            ExportArgs {
                filter: filter(ns),
                with_text: ns.flag("with_text"),
                copy: ns.flag("copy"),
            },
        ),
        "ignore" => display::ignore(
            v,
            &IgnoreArgs {
                id: ns.text("id").unwrap_or_default().to_string(),
                reason: ns.text("reason").map(str::to_string),
                undo: ns.flag("undo"),
            },
        ),
        "html" => match html(v, ns.flag("open")) {
            Ok(code) => Ok(code),
            Err(ReportError::State(e)) => Err(e),
            Err(ReportError::Write(e)) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "seqnix: the report could not be written ({})",
                    seqnix::state::os_error_text(&e)
                );
                Ok(1)
            }
        },
        // The page of the project's website: the same for everyone, nothing
        // of this computer in it, to standard output.
        "settings" if ns.flag("web") => {
            if ns.flag("open") {
                let _ = writeln!(
                    std::io::stderr(),
                    "seqnix: --web prints the page, it cannot also open it"
                );
                return Ok(2);
            }
            let page = seqnix::settings::build_web_settings_page();
            match std::io::stdout().write_all(page.as_bytes()) {
                Ok(()) => Ok(0),
                Err(e) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "seqnix: the page could not be written ({})",
                        seqnix::state::os_error_text(&e)
                    );
                    Ok(1)
                }
            }
        }
        "settings" => match seqnix::settings::settings(v, ns.flag("open")) {
            Ok(code) => Ok(code),
            Err(ReportError::State(e)) => Err(e),
            Err(ReportError::Write(e)) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "seqnix: the settings page could not be written ({})",
                    seqnix::state::os_error_text(&e)
                );
                Ok(1)
            }
        },
        "deliver" => {
            let mut notify = notify_send(set("SEQNIX_NO_NOTIFY"));
            let now = clock();
            let rebuild = seqnix::shared::deliver_for_user(
                now,
                &mut notify,
                seqnix::shared::failures_are_mine(),
            )?;
            if rebuild {
                report_after_check(now);
            }
            Ok(0)
        }
        // "selftest", the last one the parser knows.
        _ => {
            let (lines, code) = seqnix::selftest::selftest();
            for l in lines {
                v.say(&l);
            }
            Ok(code)
        }
    }
}
