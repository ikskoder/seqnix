//! Running another program (nix-store, curl, gzip, brotli, notify-send)
//! with a time limit, a size limit on what it writes, and optionally input
//! and a chosen environment.

use crate::SourceError;
use crate::text::clean;
use std::io::{Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// More output than any of the programs this tool runs gives through
/// `run`; the package index is read piece by piece elsewhere.
pub const MAX_OUTPUT: u64 = 256 << 20;

/// What to run.
pub struct Job<'a> {
    pub cmd: &'a [&'a str],
    /// Written to the program's input, then closed. None: no input.
    /// Shared with the thread that writes it: a large input (a feed to
    /// unpack) is not copied for that.
    pub input: Option<std::sync::Arc<Vec<u8>>>,
    /// Some: the program gets only these variables. None: the tool's own.
    pub env: Option<Vec<(String, String)>>,
    pub timeout: Duration,
    /// More than this on either output stops the program.
    pub max_output: u64,
}

impl<'a> Job<'a> {
    pub fn new(cmd: &'a [&'a str], timeout: Duration) -> Self {
        Job {
            cmd,
            input: None,
            env: None,
            timeout,
            max_output: MAX_OUTPUT,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RunError {
    NotFound,
    CannotStart,
    Timeout,
    /// Wrote more than `max_output` on one of its outputs.
    TooLarge,
    CannotWait,
}

#[derive(Debug)]
pub struct Output {
    /// The exit code, or minus the signal number, as Python's `subprocess`
    /// reports it.
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Kills the program on every way out of `run_job` that did not wait for it.
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

/// Reads all of a pipe in a thread of its own, so that neither pipe can
/// fill and stall the program. Past `max` bytes it raises `over` and stops.
fn drain(
    pipe: Option<impl Read + Send + 'static>,
    max: u64,
    over: Arc<AtomicBool>,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = pipe {
            let _ = p.take(max.saturating_add(1)).read_to_end(&mut buf);
        }
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max {
            over.store(true, Ordering::Relaxed);
            buf.clear();
        }
        buf
    })
}

fn code_of(status: ExitStatus) -> i32 {
    status.code().unwrap_or_else(|| {
        use std::os::unix::process::ExitStatusExt;
        status.signal().map_or(-1, i32::saturating_neg)
    })
}

/// Runs a job to its end, or stops it at the time or size limit.
pub fn run_job(job: &Job) -> Result<Output, RunError> {
    let Some((prog, args)) = job.cmd.split_first() else {
        return Err(RunError::CannotStart);
    };
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(if job.input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(env) = &job.env {
        cmd.env_clear();
        cmd.envs(env.iter().map(|(k, v)| (k, v)));
    }
    let child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            RunError::NotFound
        } else {
            RunError::CannotStart
        }
    })?;
    let mut guard = Guard(child);
    let over = Arc::new(AtomicBool::new(false));
    let out = drain(guard.0.stdout.take(), job.max_output, Arc::clone(&over));
    let err = drain(guard.0.stderr.take(), job.max_output, Arc::clone(&over));
    if let (Some(mut stdin), Some(input)) = (guard.0.stdin.take(), job.input.clone()) {
        // A program that stops reading early closes the pipe: not an error
        // here, its exit code says what happened.
        thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let deadline = Instant::now().checked_add(job.timeout);
    let status = loop {
        if over.load(Ordering::Relaxed) {
            return Err(RunError::TooLarge);
        }
        match guard.0.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(_) => return Err(RunError::CannotWait),
        }
        if deadline.is_none_or(|d| Instant::now() >= d) {
            return Err(RunError::Timeout);
        }
        thread::sleep(Duration::from_millis(10));
    };
    // The program has ended. Its outputs end with it, unless a child of its
    // own still holds them open: the readers get until the same deadline,
    // and are left behind after it (only the direct child can be killed).
    while !(out.is_finished() && err.is_finished()) {
        if over.load(Ordering::Relaxed) {
            return Err(RunError::TooLarge);
        }
        if deadline.is_none_or(|d| Instant::now() >= d) {
            return Err(RunError::Timeout);
        }
        thread::sleep(Duration::from_millis(10));
    }
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    if over.load(Ordering::Relaxed) {
        return Err(RunError::TooLarge);
    }
    Ok(Output {
        code: code_of(status),
        stdout,
        stderr,
    })
}

/// A helper program: the absolute path in `var` (the Nix package sets it),
/// else the first `name` in an absolute directory of PATH.
pub fn find_program(var: &str, name: &str) -> Option<std::path::PathBuf> {
    if let Some(p) = std::env::var_os(var).filter(|p| !p.is_empty()) {
        // Only an absolute path: a relative one would depend on where the
        // tool was started.
        let p = std::path::PathBuf::from(p);
        return p.is_absolute().then_some(p);
    }
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// A program whose output is read piece by piece while it runs (brotli
/// unpacking the package index): pieces come through a reader thread, so a
/// stalled program cannot hold the tool past the deadline. Dropping it
/// stops the program.
pub struct Stream {
    guard: Guard,
    pieces: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    deadline: Option<Instant>,
    left: u64,
}

/// Size of one piece.
const PIECE: usize = 1 << 20;

impl Stream {
    /// Starts `job` (its input written by a thread, its error output
    /// dropped). `max_output` limits the whole output, `timeout` the whole
    /// run.
    pub fn start(job: &Job) -> Result<Stream, RunError> {
        let Some((prog, args)) = job.cmd.split_first() else {
            return Err(RunError::CannotStart);
        };
        let mut cmd = Command::new(prog);
        cmd.args(args)
            .stdin(if job.input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(env) = &job.env {
            cmd.env_clear();
            cmd.envs(env.iter().map(|(k, v)| (k, v)));
        }
        let child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                RunError::NotFound
            } else {
                RunError::CannotStart
            }
        })?;
        let mut guard = Guard(child);
        if let (Some(mut stdin), Some(input)) = (guard.0.stdin.take(), job.input.clone()) {
            thread::spawn(move || {
                let _ = stdin.write_all(&input);
            });
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        if let Some(mut out) = guard.0.stdout.take() {
            thread::spawn(move || {
                // Whole pieces: a pipe gives 64 kB per read, and a reader that
                // looks at the whole buffer per piece should see few of them.
                loop {
                    let mut buf = Vec::with_capacity(PIECE);
                    match (&mut out).take(PIECE as u64).read_to_end(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => {
                            if tx.send(Ok(buf)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
            });
        }
        Ok(Stream {
            guard,
            pieces: rx,
            deadline: Instant::now().checked_add(job.timeout),
            left: job.max_output,
        })
    }

    /// The next piece of output, None at its end.
    pub fn next_piece(&mut self) -> Result<Option<Vec<u8>>, RunError> {
        let wait = self
            .deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
            .unwrap_or_default();
        match self.pieces.recv_timeout(wait) {
            Ok(Ok(piece)) => {
                let n = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                self.left = self.left.checked_sub(n).ok_or(RunError::TooLarge)?;
                Ok(Some(piece))
            }
            Ok(Err(_)) => Err(RunError::CannotWait),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(RunError::Timeout),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    /// The exit code, once the output has ended (minus the signal number
    /// for a program that was killed).
    pub fn finish(mut self) -> Result<i32, RunError> {
        loop {
            match self.guard.0.try_wait() {
                Ok(Some(status)) => return Ok(code_of(status)),
                Ok(None) => {}
                Err(_) => return Err(RunError::CannotWait),
            }
            if self.deadline.is_none_or(|d| Instant::now() >= d) {
                return Err(RunError::Timeout);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn program_name(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

/// Runs `cmd` with no input and returns its output as text. A program that
/// is missing, does not finish within `timeout`, writes too much, or ends
/// with a code outside `ok_codes` is a source that could not be looked at,
/// with a message in the tool's own words.
pub fn run(cmd: &[&str], timeout: Duration, ok_codes: &[i32]) -> Result<String, SourceError> {
    let prog = cmd.first().copied().unwrap_or_default();
    let name = program_name(prog);
    let out = run_job(&Job::new(cmd, timeout)).map_err(|e| {
        SourceError(match e {
            RunError::NotFound => format!("program {prog} not found"),
            RunError::Timeout => format!("{name} did not answer within {} s", timeout.as_secs()),
            RunError::TooLarge => format!("{name} wrote more than {} MB", MAX_OUTPUT >> 20),
            RunError::CannotStart => format!("{name} could not be started"),
            RunError::CannotWait => format!("{name} could not be waited for"),
        })
    })?;
    if !ok_codes.contains(&out.code) {
        return Err(SourceError(format!(
            "{name} exited with code {}: {}",
            out.code,
            clean(&String::from_utf8_lossy(&out.stderr), 200)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
// A bound on the time a test took tells "stopped" from "waited the whole
// 20 to 50 seconds", with room for a build machine under full load: these
// tests run in the package build on the user's machine.
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(5);

    #[test]
    fn outcomes() {
        assert_eq!(run(&["sh", "-c", "echo hi"], S, &[0]), Ok("hi\n".into()));
        assert_eq!(
            run(&["sh", "-c", "echo bad >&2; exit 3"], S, &[0]),
            Err(SourceError("sh exited with code 3: bad".into()))
        );
        assert_eq!(run(&["sh", "-c", "exit 3"], S, &[0, 3]), Ok(String::new()));
        assert_eq!(
            run(&["/nonexistent/prog"], S, &[0]),
            Err(SourceError("program /nonexistent/prog not found".into()))
        );
        let started = Instant::now();
        assert_eq!(
            run(&["sh", "-c", "sleep 30"], Duration::from_millis(300), &[0]),
            Err(SourceError("sh did not answer within 0 s".into()))
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        // Output larger than a pipe buffer on both pipes at once.
        let big = run(
            &[
                "sh",
                "-c",
                "head -c 300000 /dev/zero; head -c 300000 /dev/zero >&2",
            ],
            S,
            &[0],
        );
        assert_eq!(big.map(|s| s.len()), Ok(300_000));
    }

    #[test]
    fn streams() {
        let mut job = Job::new(&["sh", "-c", "head -c 3000000 /dev/zero"], S);
        job.max_output = 3_000_000;
        let mut total = 0usize;
        let mut st = Stream::start(&job).map_err(|e| format!("{e:?}"));
        if let Ok(s) = st.as_mut() {
            while let Ok(Some(p)) = s.next_piece() {
                total = total.saturating_add(p.len());
            }
        }
        assert_eq!(total, 3_000_000);
        assert_eq!(
            st.and_then(|s| s.finish().map_err(|e| format!("{e:?}"))),
            Ok(0)
        );
        // Over the limit, and a program that stalls.
        job.max_output = 1_000_000;
        let over = Stream::start(&job).map(|mut s| {
            loop {
                match s.next_piece() {
                    Ok(Some(_)) => continue,
                    other => break other.map(|_| ()),
                }
            }
        });
        assert_eq!(over.ok(), Some(Err(RunError::TooLarge)));
        let started = Instant::now();
        let stall = Job::new(&["sh", "-c", "sleep 30"], Duration::from_millis(300));
        let stalled = Stream::start(&stall).map(|mut s| s.next_piece().map(|_| ()));
        assert_eq!(stalled.ok(), Some(Err(RunError::Timeout)));
        assert!(started.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn limits_input_and_environment() {
        let mut job = Job::new(&["sh", "-c", "head -c 1001 /dev/zero"], S);
        job.max_output = 1000;
        assert_eq!(run_job(&job).map(|o| o.code), Err(RunError::TooLarge));
        // Exactly at the limit is fine, and an endless writer is stopped.
        job.max_output = 1001;
        assert_eq!(run_job(&job).map(|o| o.stdout.len()), Ok(1001));
        let mut endless = Job::new(&["sh", "-c", "yes"], S);
        endless.max_output = 1 << 20;
        let started = Instant::now();
        assert_eq!(run_job(&endless).map(|o| o.code), Err(RunError::TooLarge));
        assert!(started.elapsed() < Duration::from_secs(15));

        // A grandchild that keeps the outputs open does not hold the run
        // past its deadline.
        let started = Instant::now();
        let held = Job::new(&["sh", "-c", "sleep 20 & echo hi"], Duration::from_secs(1));
        assert_eq!(run_job(&held).map(|o| o.code), Err(RunError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(12));

        let mut cat = Job::new(&["cat"], S);
        cat.input = Some(std::sync::Arc::new(vec![b'x'; 200_000]));
        assert_eq!(run_job(&cat).map(|o| o.stdout.len()), Ok(200_000));

        let path = std::env::var("PATH").unwrap_or_default();
        let mut env = Job::new(&["sh", "-c", "echo \"${HOME:-none} $X\""], S);
        env.env = Some(vec![("PATH".into(), path), ("X".into(), "y".into())]);
        assert_eq!(run_job(&env).map(|o| o.stdout), Ok(b"none y\n".to_vec()));
    }
}
