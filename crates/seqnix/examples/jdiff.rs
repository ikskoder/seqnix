// Port check of the JSON module: reads documents, one per line in hex (as
// tests/port/jdiff_gen.py writes them), and prints for each "OK " and the
// value written as Python's json.dumps(v, separators=(",", ":")) writes it,
// or "ERR" ("lossy" as argument: bytes that are not UTF-8 replaced first,
// as for network feeds). Every value read is also written in both styles and read back:
// one that does not come back the same prints "ROUNDTRIP" instead.
use seqnix::json::{COMPACT, PYTHON_DEFAULT, Style, dump, parse, parse_lossy};
use std::io::{BufRead, Write};

fn unhex(s: &str) -> Vec<u8> {
    if s == "_" {
        return Vec::new();
    }
    s.as_bytes()
        .chunks(2)
        .filter_map(|c| {
            std::str::from_utf8(c)
                .ok()
                .and_then(|t| u8::from_str_radix(t, 16).ok())
        })
        .collect()
}

const CANON: Style = Style {
    ascii: true,
    spaced: false,
    sort_keys: false,
};

fn main() -> std::io::Result<()> {
    // With the argument "lossy": read as network feeds are read.
    let lossy = std::env::args().nth(1).as_deref() == Some("lossy");
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in stdin.lock().lines() {
        let doc = unhex(line?.trim_end());
        let read = if lossy {
            parse_lossy(&doc)
        } else {
            parse(&doc)
        };
        match read {
            Ok(v) => {
                let back = [COMPACT, PYTHON_DEFAULT, CANON]
                    .into_iter()
                    .all(|st| parse(dump(&v, st).as_bytes()).as_ref() == Ok(&v));
                if back {
                    writeln!(out, "OK {}", dump(&v, CANON))?;
                } else {
                    writeln!(out, "ROUNDTRIP")?;
                }
            }
            Err(_) => writeln!(out, "ERR")?,
        }
    }
    out.flush()
}
