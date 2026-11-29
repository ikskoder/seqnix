// Check of the phrase search: one JSON text per line (as
// tests/port/phrase_gen.py writes them), prints [narrow hit, wide hit,
// digest] as JSON.
use seqnix::json::{self, Value};
use seqnix::wording::{mal_hit, wide_hit, wording_digest};
use std::io::{BufRead, Write};

fn main() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        let Ok(Value::String(t)) = json::parse(line.as_bytes()) else {
            writeln!(out, "BADCASE")?;
            continue;
        };
        writeln!(
            out,
            "[{}, {}, \"{}\"]",
            mal_hit(&t),
            wide_hit(&t),
            wording_digest(&t)
        )?;
    }
    Ok(())
}
