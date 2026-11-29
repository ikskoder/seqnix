//! The command line, read as Python 3.13's argparse reads a command line:
//! the same answers to every argument list (what is set, the help and usage
//! texts, the error lines and exit code 2).
//!
//! This is argparse's own algorithm for the parts the tool uses (options
//! with no value or one value, choices, `int` values, one positional per
//! parser with one value, any number of values or a subcommand), not a
//! description of its results: each argument is first classed as an option,
//! a value or `--`, then options and positionals are consumed in turn, a
//! long option may be shortened to any prefix that names one option, a
//! subcommand gets the rest of the line, and what nobody took is refused by
//! the top level. The help and usage texts are argparse's output at 80
//! columns (`cli_text.rs`, first generated from the first version of the
//! tool, kept by hand since: the test `help_names_every_option` ties them to
//! the option table).
//!
//! Deliberate differences: help is always formatted for 80 columns (argparse
//! used the terminal's width), an argument that is not UTF-8 is read with
//! replacement characters, and digits of other scripts are not digits (in a
//! number for `--backfill-days`, and in an argument that looks like a
//! negative number).

use crate::cli_text::PARSERS;
use crate::text::{is_space, py_repr};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nargs {
    /// A flag (`store_true`, help).
    Zero,
    /// One value.
    One,
    /// `nargs="*"` (positional only).
    Star,
    /// The subcommand and everything after it.
    Parser,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Help,
    Flag,
    Text,
    Int,
}

#[derive(Debug)]
struct Opt {
    strings: &'static [&'static str],
    dest: &'static str,
    kind: Kind,
    choices: Option<&'static [&'static str]>,
}

impl Opt {
    fn nargs(&self) -> Nargs {
        match self.kind {
            Kind::Help | Kind::Flag => Nargs::Zero,
            Kind::Text | Kind::Int => Nargs::One,
        }
    }

    fn name(&self) -> String {
        self.strings.join("/")
    }
}

#[derive(Debug)]
struct Pos {
    dest: &'static str,
    nargs: Nargs,
    choices: Option<&'static [&'static str]>,
}

struct Parser {
    /// "" for the top level, else the subcommand.
    name: &'static str,
    opts: Vec<Opt>,
    pos: Option<Pos>,
}

/// The choices of `--min-level`: the words people see (`findings::level_word`),
/// not the level ids. `main.rs` turns the chosen word into its id.
pub const LEVEL_WORDS: [&str; 4] = ["low", "medium", "high", "critical"];
const STATES: [&str; 3] = ["open", "closed", "ignored"];
const NAME_MATCH: [&str; 3] = ["auto", "now", "skip"];
pub const COMMANDS: [&str; 11] = [
    "check", "status", "brief", "list", "show", "export", "ignore", "html", "settings", "deliver",
    "selftest",
];

const HELP: Opt = Opt {
    strings: &["-h", "--help"],
    dest: "help",
    kind: Kind::Help,
    choices: None,
};

const fn flag(s: &'static [&'static str], dest: &'static str) -> Opt {
    Opt {
        strings: s,
        dest,
        kind: Kind::Flag,
        choices: None,
    }
}

const fn text(
    s: &'static [&'static str],
    dest: &'static str,
    choices: Option<&'static [&'static str]>,
) -> Opt {
    Opt {
        strings: s,
        dest,
        kind: Kind::Text,
        choices,
    }
}

fn parser(name: &'static str) -> Parser {
    let filters = || {
        vec![
            flag(&["--all"], "all"),
            text(&["--min-level"], "level", Some(&LEVEL_WORDS)),
            text(&["--state"], "state", Some(&STATES)),
            text(&["--since"], "since", None),
        ]
    };
    let id = || {
        Some(Pos {
            dest: "id",
            nargs: Nargs::One,
            choices: None,
        })
    };
    let (mut opts, pos) = match name {
        "" => (
            vec![],
            Some(Pos {
                dest: "cmd",
                nargs: Nargs::Parser,
                choices: Some(&COMMANDS),
            }),
        ),
        "check" => (
            vec![
                flag(&["--only-if-due"], "only_if_due"),
                flag(&["--no-notify"], "no_notify"),
                flag(&["--quiet"], "quiet"),
                text(&["--name-match"], "name_match", Some(&NAME_MATCH)),
                Opt {
                    strings: &["--backfill-days"],
                    dest: "backfill_days",
                    kind: Kind::Int,
                    choices: None,
                },
            ],
            None,
        ),
        "list" => (filters(), None),
        "show" => (vec![], id()),
        "export" => {
            let mut o = filters();
            o.push(flag(&["--with-text"], "with_text"));
            o.push(flag(&["--copy"], "copy"));
            (
                o,
                Some(Pos {
                    dest: "ids",
                    nargs: Nargs::Star,
                    choices: None,
                }),
            )
        }
        "ignore" => (
            vec![
                text(&["--reason"], "reason", None),
                flag(&["--undo"], "undo"),
            ],
            id(),
        ),
        "html" => (vec![flag(&["--open"], "open")], None),
        "settings" => (
            vec![flag(&["--open"], "open"), flag(&["--web"], "web")],
            None,
        ),
        _ => (vec![], None),
    };
    opts.insert(0, HELP);
    Parser { name, opts, pos }
}

/// What the command line set. Absent: the option's default.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Bool(bool),
    Text(Option<String>),
    Int(i64),
    List(Vec<String>),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Namespace {
    pub values: BTreeMap<&'static str, Val>,
}

impl Namespace {
    pub fn cmd(&self) -> Option<&str> {
        self.text("cmd")
    }

    pub fn flag(&self, dest: &str) -> bool {
        matches!(self.values.get(dest), Some(Val::Bool(true)))
    }

    pub fn text(&self, dest: &str) -> Option<&str> {
        match self.values.get(dest) {
            Some(Val::Text(Some(s))) => Some(s),
            _ => None,
        }
    }

    pub fn int(&self, dest: &str) -> Option<i64> {
        match self.values.get(dest) {
            Some(Val::Int(n)) => Some(*n),
            _ => None,
        }
    }

    pub fn list(&self, dest: &str) -> &[String] {
        match self.values.get(dest) {
            Some(Val::List(l)) => l,
            _ => &[],
        }
    }
}

/// The answer to a command line.
#[derive(Clone, Debug, PartialEq)]
pub enum Cli {
    Run(Namespace),
    /// Help (code 0, on stdout) or an error (code 2, usage and message on
    /// stderr).
    Exit {
        code: u8,
        out: String,
        err: String,
    },
}

/// Python's `int()` of a text: spaces around, a sign, ASCII digits with
/// single underscores between them, at most 4300 digits. A number beyond
/// 64 bits is held at the nearest bound: the calendar check of the run
/// refuses it.
pub fn py_int(s: &str) -> Option<i64> {
    let s = s.trim_matches(is_space);
    let (neg, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let ok = !digits.is_empty()
        && !digits.starts_with('_')
        && !digits.ends_with('_')
        && !digits.contains("__")
        && digits.chars().all(|c| c.is_ascii_digit() || c == '_');
    if !ok {
        return None;
    }
    let digits = digits.replace('_', "");
    if digits.len() > 4300 {
        return None;
    }
    let signed = if neg { format!("-{digits}") } else { digits };
    Some(
        signed
            .parse::<i64>()
            .unwrap_or(if neg { i64::MIN } else { i64::MAX }),
    )
}

/// An argparse error: the message, and the action it names (None: none).
struct ArgError {
    action: Option<String>,
    message: String,
}

impl ArgError {
    fn text(&self) -> String {
        match &self.action {
            Some(a) => format!("argument {a}: {}", self.message),
            None => self.message.clone(),
        }
    }
}

/// How a parse stops early.
enum Stop {
    Error(ArgError),
    /// Help, or an error a subcommand already formatted.
    Exit {
        code: u8,
        out: String,
        err: String,
    },
}

impl From<ArgError> for Stop {
    fn from(e: ArgError) -> Self {
        Stop::Error(e)
    }
}

fn texts(name: &str) -> (&'static str, &'static str) {
    PARSERS
        .iter()
        .find(|p| p.0 == name)
        .map_or(("", ""), |p| (p.1, p.2))
}

fn prog(name: &str) -> String {
    if name.is_empty() {
        "seqnix".to_string()
    } else {
        format!("seqnix {name}")
    }
}

fn error_exit(name: &str, message: &str) -> Stop {
    Stop::Exit {
        code: 2,
        out: String::new(),
        err: format!("{}{}: error: {message}\n", texts(name).0, prog(name)),
    }
}

/// One reading of an option argument: the option (None: unknown), the
/// option string, the separator and the attached value.
type OptTuple = (Option<usize>, String, Option<String>, Option<String>);

/// `^-\d+$|^-\d*\.\d+$`, with Python's `$` also before a final newline.
fn negative_number(s: &str) -> bool {
    let s = s.strip_suffix('\n').unwrap_or(s);
    let Some(rest) = s.strip_prefix('-') else {
        return false;
    };
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if digits(rest) {
        return true;
    }
    match rest.split_once('.') {
        Some((a, b)) => (a.is_empty() || digits(a)) && digits(b),
        None => false,
    }
}

impl Parser {
    fn strings(&self) -> impl Iterator<Item = (usize, &'static str)> + '_ {
        self.opts
            .iter()
            .enumerate()
            .flat_map(|(i, o)| o.strings.iter().map(move |s| (i, *s)))
    }

    fn exact(&self, s: &str) -> Option<usize> {
        self.strings().find(|(_, o)| *o == s).map(|(i, _)| i)
    }

    /// `_parse_optional`: None for a positional value.
    fn parse_optional(&self, arg: &str) -> Option<Vec<OptTuple>> {
        if !arg.starts_with('-') {
            return None;
        }
        if let Some(i) = self.exact(arg) {
            return Some(vec![(Some(i), arg.to_string(), None, None)]);
        }
        if arg.chars().count() == 1 {
            return None;
        }
        if let Some((name, value)) = arg.split_once('=')
            && let Some(i) = self.exact(name)
        {
            return Some(vec![(
                Some(i),
                name.to_string(),
                Some("=".to_string()),
                Some(value.to_string()),
            )]);
        }
        let tuples = self.option_tuples(arg);
        if !tuples.is_empty() {
            return Some(tuples);
        }
        if negative_number(arg) {
            return None;
        }
        if arg.contains(' ') {
            return None;
        }
        Some(vec![(None, arg.to_string(), None, None)])
    }

    /// `_get_option_tuples`: the options a shortened or attached form may
    /// stand for.
    fn option_tuples(&self, arg: &str) -> Vec<OptTuple> {
        let mut out = Vec::new();
        let (prefix, sep, explicit) = match arg.split_once('=') {
            Some((p, e)) => (p, Some("=".to_string()), Some(e.to_string())),
            None => (arg, None, None),
        };
        let second = arg.chars().nth(1);
        if second == Some('-') {
            for (i, s) in self.strings() {
                if s.starts_with(prefix) {
                    out.push((Some(i), s.to_string(), sep.clone(), explicit.clone()));
                }
            }
        } else {
            let cut = arg.char_indices().nth(2).map_or(arg.len(), |(at, _)| at);
            let (short, attached) = (arg.get(..cut).unwrap_or(arg), arg.get(cut..).unwrap_or(""));
            for (i, s) in self.strings() {
                if s == short {
                    out.push((
                        Some(i),
                        s.to_string(),
                        Some(String::new()),
                        Some(attached.to_string()),
                    ));
                } else if s.starts_with(prefix) {
                    out.push((Some(i), s.to_string(), sep.clone(), explicit.clone()));
                }
            }
        }
        out
    }
}

/// One parse of `args` by `p`: the values set, and the arguments nobody
/// took.
struct Run<'a> {
    p: &'a Parser,
    args: &'a [String],
    pattern: Vec<char>,
    tuples: BTreeMap<usize, Vec<OptTuple>>,
    ns: Namespace,
    extras: Vec<String>,
    /// Unrecognized arguments a subcommand left for the top level.
    unrecognized: Vec<String>,
    pos_left: bool,
    pos_seen: bool,
}

impl Run<'_> {
    fn store(&mut self, o: &Opt, value: Option<&str>) -> Result<(), Stop> {
        match (o.kind, value) {
            (Kind::Help, _) => {
                return Err(Stop::Exit {
                    code: 0,
                    out: texts(self.p.name).1.to_string(),
                    err: String::new(),
                });
            }
            (Kind::Flag, _) => {
                self.ns.values.insert(o.dest, Val::Bool(true));
            }
            (Kind::Int, Some(v)) => match py_int(v) {
                Some(n) => {
                    self.ns.values.insert(o.dest, Val::Int(n));
                }
                None => {
                    return Err(ArgError {
                        action: Some(o.name()),
                        message: format!("invalid int value: {}", py_repr(v)),
                    }
                    .into());
                }
            },
            (_, v) => {
                let v = v.unwrap_or_default();
                if let Some(ch) = o.choices
                    && !ch.contains(&v)
                {
                    return Err(ArgError {
                        action: Some(o.name()),
                        message: invalid_choice(v, ch),
                    }
                    .into());
                }
                self.ns
                    .values
                    .insert(o.dest, Val::Text(Some(v.to_string())));
            }
        }
        Ok(())
    }

    /// `consume_optional`.
    fn consume_optional(&mut self, start: usize) -> Result<usize, Stop> {
        let tuples = self.tuples.get(&start).cloned().unwrap_or_default();
        if tuples.len() > 1 {
            let names: Vec<&str> = tuples.iter().map(|t| t.1.as_str()).collect();
            return Err(ArgError {
                action: None,
                message: format!(
                    "ambiguous option: {} could match {}",
                    self.args.get(start).map_or("", String::as_str),
                    names.join(", ")
                ),
            }
            .into());
        }
        let Some((first, mut option_string, mut sep, mut explicit)) = tuples.into_iter().next()
        else {
            return Ok(start.saturating_add(1));
        };
        let mut action = first;
        let mut taken: Vec<(usize, Option<String>)> = Vec::new();
        let stop;
        loop {
            let Some(a) = action else {
                self.extras
                    .push(self.args.get(start).cloned().unwrap_or_default());
                return Ok(start.saturating_add(1));
            };
            let opt = self.p.opts.get(a).ok_or_else(|| ArgError {
                action: None,
                message: String::new(),
            })?;
            if let Some(ex) = explicit.clone() {
                let second = option_string.chars().nth(1);
                if opt.nargs() == Nargs::Zero && second != Some('-') && !ex.is_empty() {
                    if sep.as_deref().is_some_and(|s| !s.is_empty()) || ex.starts_with('-') {
                        return Err(ArgError {
                            action: Some(opt.name()),
                            message: format!("ignored explicit argument {}", py_repr(&ex)),
                        }
                        .into());
                    }
                    taken.push((a, None));
                    let mut chars = ex.chars();
                    let c0 = chars.next().unwrap_or_default();
                    let lead = option_string.chars().next().unwrap_or('-');
                    option_string = format!("{lead}{c0}");
                    if let Some(next) = self.p.exact(&option_string) {
                        action = Some(next);
                        let rest: String = chars.collect();
                        if rest.is_empty() {
                            sep = None;
                            explicit = None;
                        } else if let Some(r) = rest.strip_prefix('=') {
                            sep = Some("=".into());
                            explicit = Some(r.to_string());
                        } else {
                            sep = Some(String::new());
                            explicit = Some(rest);
                        }
                    } else {
                        self.extras.push(format!("{lead}{ex}"));
                        stop = start.saturating_add(1);
                        break;
                    }
                } else if opt.nargs() == Nargs::One {
                    stop = start.saturating_add(1);
                    taken.push((a, Some(ex)));
                    break;
                } else {
                    return Err(ArgError {
                        action: Some(opt.name()),
                        message: format!("ignored explicit argument {}", py_repr(&ex)),
                    }
                    .into());
                }
            } else {
                let next = start.saturating_add(1);
                match opt.nargs() {
                    Nargs::One => {
                        if self.pattern.get(next) != Some(&'A') {
                            return Err(ArgError {
                                action: Some(opt.name()),
                                message: "expected one argument".into(),
                            }
                            .into());
                        }
                        taken.push((a, self.args.get(next).cloned()));
                        stop = next.saturating_add(1);
                    }
                    _ => {
                        taken.push((a, None));
                        stop = next;
                    }
                }
                break;
            }
        }
        for (a, value) in taken {
            if let Some(opt) = self.p.opts.get(a) {
                self.store(opt, value.as_deref())?;
            }
        }
        Ok(stop)
    }

    /// `consume_positionals` for the one positional a parser here has.
    fn consume_positionals(&mut self, start: usize) -> Result<usize, Stop> {
        let Some(pos) = self.p.pos.as_ref().filter(|_| self.pos_left) else {
            return Ok(start);
        };
        let pat: &[char] = self.pattern.get(start..).unwrap_or_default();
        let lead = pat.iter().take_while(|c| **c == '-').count();
        let count = match pos.nargs {
            Nargs::One => {
                if pat.get(lead) == Some(&'A') {
                    let trail = pat
                        .iter()
                        .skip(lead.saturating_add(1))
                        .take_while(|c| **c == '-')
                        .count();
                    Some(lead.saturating_add(1).saturating_add(trail))
                } else {
                    None
                }
            }
            Nargs::Star => Some(pat.iter().take_while(|c| **c == 'A' || **c == '-').count()),
            Nargs::Parser => (pat.get(lead) == Some(&'A')).then_some(pat.len()),
            Nargs::Zero => Some(0),
        };
        let Some(count) = count else {
            return Ok(start);
        };
        // argparse's rule for several positionals: with one per parser it cannot
        // be reached (seen with a break: no argument list tells it apart).
        if count == 0 && pat.first() == Some(&'O') {
            // A match of nothing right before an option is dropped: the
            // positional waits for its values after the option.
            return Ok(start);
        }
        let end = start.saturating_add(count);
        let mut args: Vec<String> = self.args.get(start..end).unwrap_or_default().to_vec();
        let has_dash = self
            .pattern
            .get(start..end)
            .unwrap_or_default()
            .contains(&'-');
        if pos.nargs == Nargs::Parser {
            if self.pattern.get(start) == Some(&'-')
                && let Some(i) = args.iter().position(|a| a == "--")
            {
                args.remove(i);
            }
        } else if has_dash && let Some(i) = args.iter().position(|a| a == "--") {
            args.remove(i);
        }
        self.pos_left = false;
        self.pos_seen = true;
        match pos.nargs {
            Nargs::Star => {
                self.ns.values.insert(pos.dest, Val::List(args));
            }
            Nargs::Parser => {
                let name = args.first().cloned().unwrap_or_default();
                let ch = pos.choices.unwrap_or_default();
                if !ch.contains(&name.as_str()) {
                    return Err(ArgError {
                        action: Some(pos.dest.to_string()),
                        message: invalid_choice(&name, ch),
                    }
                    .into());
                }
                self.ns
                    .values
                    .insert(pos.dest, Val::Text(Some(name.clone())));
                let sub = parser(COMMANDS.iter().find(|c| **c == name).copied().unwrap_or(""));
                let (ns, extras) = parse_known(&sub, args.get(1..).unwrap_or_default())?;
                self.ns.values.extend(ns.values);
                self.unrecognized.extend(extras);
            }
            _ => {
                self.ns
                    .values
                    .insert(pos.dest, Val::Text(args.into_iter().next()));
            }
        }
        Ok(end)
    }
}

fn invalid_choice(v: &str, choices: &[&str]) -> String {
    let list: Vec<String> = choices.iter().map(|c| py_repr(c)).collect();
    format!(
        "invalid choice: {} (choose from {})",
        py_repr(v),
        list.join(", ")
    )
}

fn defaults(p: &Parser) -> Namespace {
    let mut ns = Namespace::default();
    for o in &p.opts {
        let v = match (o.kind, o.dest) {
            (Kind::Help, _) => continue,
            (Kind::Flag, _) => Val::Bool(false),
            (Kind::Int, _) => Val::Int(crate::check::BACKFILL_DAYS),
            (_, "name_match") => Val::Text(Some("auto".into())),
            _ => Val::Text(None),
        };
        ns.values.insert(o.dest, v);
    }
    if let Some(pos) = &p.pos {
        ns.values.insert(
            pos.dest,
            if pos.nargs == Nargs::Star {
                Val::List(Vec::new())
            } else {
                Val::Text(None)
            },
        );
    }
    ns
}

/// `parse_known_args` of one parser: an error is formatted with this
/// parser's usage, as argparse's `error()` of that parser does.
fn parse_known(p: &Parser, args: &[String]) -> Result<(Namespace, Vec<String>), Stop> {
    let mut run = Run {
        p,
        args,
        pattern: Vec::new(),
        tuples: BTreeMap::new(),
        ns: defaults(p),
        extras: Vec::new(),
        unrecognized: Vec::new(),
        pos_left: p.pos.is_some(),
        pos_seen: false,
    };
    let mut rest = false;
    for (i, a) in args.iter().enumerate() {
        if rest {
            run.pattern.push('A');
        } else if a == "--" {
            run.pattern.push('-');
            rest = true;
        } else if let Some(t) = p.parse_optional(a) {
            run.tuples.insert(i, t);
            run.pattern.push('O');
        } else {
            run.pattern.push('A');
        }
    }
    let result = (|| -> Result<(), Stop> {
        let max = run.tuples.keys().next_back().copied();
        let mut start = 0usize;
        while let Some(max) = max.filter(|m| start <= *m) {
            let mut next = start;
            while next <= max && !run.tuples.contains_key(&next) {
                next = next.saturating_add(1);
            }
            if start != next {
                let end = run.consume_positionals(start)?;
                if end > start {
                    start = end;
                    continue;
                }
                start = end;
            }
            if !run.tuples.contains_key(&start) {
                run.extras
                    .extend(args.get(start..next).unwrap_or_default().iter().cloned());
                start = next;
            }
            start = run.consume_optional(start)?;
        }
        let stop = run.consume_positionals(start)?;
        run.extras
            .extend(args.get(stop..).unwrap_or_default().iter().cloned());
        if let Some(pos) = &p.pos
            && pos.nargs == Nargs::One
            && !run.pos_seen
        {
            return Err(ArgError {
                action: None,
                message: format!("the following arguments are required: {}", pos.dest),
            }
            .into());
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            let mut extras = run.extras;
            extras.extend(run.unrecognized);
            Ok((run.ns, extras))
        }
        Err(Stop::Error(e)) => Err(error_exit(p.name, &e.text())),
        Err(other) => Err(other),
    }
}

/// The answer of the command line `args` (without the program name).
pub fn parse(args: &[String]) -> Cli {
    let top = parser("");
    match parse_known(&top, args) {
        Ok((ns, extras)) if extras.is_empty() => Cli::Run(ns),
        Ok((_, extras)) => {
            match error_exit("", &format!("unrecognized arguments: {}", extras.join(" "))) {
                Stop::Exit { code, out, err } => Cli::Exit { code, out, err },
                Stop::Error(_) => Cli::Exit {
                    code: 2,
                    out: String::new(),
                    err: String::new(),
                },
            }
        }
        Err(Stop::Exit { code, out, err }) => Cli::Exit { code, out, err },
        Err(Stop::Error(e)) => match error_exit("", &e.text()) {
            Stop::Exit { code, out, err } => Cli::Exit { code, out, err },
            Stop::Error(_) => Cli::Exit {
                code: 2,
                out: String::new(),
                err: String::new(),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns_of(c: Cli) -> Option<Namespace> {
        match c {
            Cli::Run(ns) => Some(ns),
            Cli::Exit { .. } => None,
        }
    }

    fn run(line: &[&str]) -> Cli {
        parse(&line.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    /// The help texts are kept by hand: each parser's usage and help name
    /// every option and every choice of the table, and nothing names a
    /// parser that does not exist.
    #[test]
    fn help_names_every_option() {
        let names: Vec<&str> = PARSERS.iter().map(|(n, _, _)| *n).collect();
        let mut want = vec![""];
        want.extend(COMMANDS);
        assert_eq!(names, want);
        for (name, usage, help) in PARSERS {
            let p = parser(name);
            for o in &p.opts {
                for s in o.strings {
                    assert!(help.contains(s), "{name}: help lacks {s}");
                }
                // usage names each option once, by its first string
                assert!(
                    usage.contains(o.strings.first().copied().unwrap_or_default()),
                    "{name}: usage lacks {}",
                    o.name()
                );
                if let Some(ch) = o.choices {
                    let set = format!("{{{}}}", ch.join(","));
                    assert!(usage.contains(&set) && help.contains(&set), "{name}: {set}");
                }
            }
            if let Some(pos) = &p.pos {
                let shown = pos
                    .choices
                    .map_or(pos.dest.to_string(), |c| format!("{{{}}}", c.join(",")));
                assert!(
                    usage.contains(&shown) && help.contains(&shown),
                    "{name}: {shown}"
                );
            }
            let head = if name.is_empty() {
                "usage: seqnix".to_string()
            } else {
                format!("usage: seqnix {name}")
            };
            assert!(usage.starts_with(&head), "{name}");
            assert!(
                help.starts_with(usage),
                "{name}: help starts with the usage"
            );
        }
    }

    #[test]
    fn every_level_choice_is_the_word_of_a_level() {
        use crate::findings::{level_id, level_word};
        use crate::matching::{LEVELS, rank};
        for (word, id) in LEVEL_WORDS.iter().zip(LEVELS) {
            assert_eq!(level_id(word), Some(id), "{word}");
            assert_eq!(level_word(id), Some(*word), "{id}");
            assert!(rank(id) >= 0, "{id}");
        }
        assert_eq!(level_id("watch"), None);
        assert_eq!(level_id("info"), None);
    }

    #[test]
    fn ints_and_reprs() {
        assert_eq!(py_int(" 30 "), Some(30));
        assert_eq!(py_int("1_0"), Some(10));
        assert_eq!(py_int("-5"), Some(-5));
        assert_eq!(py_int("+7"), Some(7));
        assert_eq!(py_int("1__0"), None);
        assert_eq!(py_int("_1"), None);
        assert_eq!(py_int("x"), None);
        assert_eq!(py_int("99999999999999999999"), Some(i64::MAX));
        assert_eq!(py_int("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(py_int(&"9".repeat(4301)), None);
        assert_eq!(py_repr("a'b"), "\"a'b\"");
        assert_eq!(py_repr("a'\"b"), "'a\\'\"b'");
        assert_eq!(
            py_repr("é\u{1b}\u{a0}\u{1F600}\u{E0001}"),
            "'é\\x1b\\xa0\u{1F600}\\U000e0001'"
        );
    }

    #[test]
    fn lines() -> Result<(), String> {
        let Some(ns) = ns_of(run(&["check", "--back=7", "--q"])) else {
            return Err("not parsed".into());
        };
        assert_eq!(ns.int("backfill_days"), Some(7));
        assert!(ns.flag("quiet"));
        let Some(ns) = ns_of(run(&["export", "--all", "SQ-1", "2"])) else {
            return Err("not parsed".into());
        };
        assert_eq!(ns.list("ids"), ["SQ-1", "2"]);
        assert!(matches!(
            run(&["export", "SQ-1", "--all", "2"]),
            Cli::Exit { code: 2, .. }
        ));
        assert!(matches!(
            run(&["list", "--s", "x"]),
            Cli::Exit { code: 2, .. }
        ));
        assert!(matches!(run(&["show", "-hx"]), Cli::Exit { code: 0, .. }));
        assert!(matches!(run(&["show"]), Cli::Exit { code: 2, .. }));
        let Some(ns) = ns_of(run(&[])) else {
            return Err("not parsed".into());
        };
        assert_eq!(ns.cmd(), None);
        Ok(())
    }
}
