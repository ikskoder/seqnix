// Port check of local time: reads `{"tz": text or null, "ts": [seconds]}`
// per line as tests/port/tz_gen.py writes them and prints the offsets from
// UTC that tz.rs gives for that `TZ` at those instants, as a JSON list.
use seqnix::json::{self, Value};
use seqnix::tz::zone_of;
use std::io::{BufRead, Write};

fn main() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        let Ok(Value::Object(case)) = json::parse(line.as_bytes()) else {
            writeln!(out, "BADCASE")?;
            continue;
        };
        let tz = case.get("tz").and_then(Value::as_str);
        let zone = zone_of(tz, None);
        let offs: Vec<String> = case
            .get("ts")
            .and_then(Value::as_array)
            .unwrap_or_default()
            .iter()
            .map(|t| zone.offset(t.as_i64().unwrap_or_default()).to_string())
            .collect();
        writeln!(out, "[{}]", offs.join(", "))?;
    }
    Ok(())
}
