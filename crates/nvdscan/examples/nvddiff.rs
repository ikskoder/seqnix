// Port check of nvdscan against vulnix: one case per line as
// tests/port/nvd_gen.py writes them, prints the answer the way the
// generator prints vulnix's ("OK <json>", "SKIP" or "FAIL"). A scan is
// compared as vulnix scans (every node wherever it applies); what the
// places of the nodes leave out of it is written to stderr, one
// "place: <name> <CVE>" line each, to be read against the records.
use nvdscan::Error;
use nvdscan::drv::{Package, package_as_vulnix as package, parse_env, patched_cves, split_name};
use nvdscan::feed::{InMemory, read_feed};
use nvdscan::json::{Style, Value, dump, parse};
use nvdscan::nvd::{Cve, Db, Reduced, Replace, Spec, reduce, scan, scan_as_vulnix};
use nvdscan::version::compare;
use std::cmp::Ordering;
use std::io::{BufRead, Write};

const STYLE: Style = Style {
    ascii: true,
    spaced: true,
    sort_keys: false,
};

fn text(v: &Value, k: &str) -> String {
    v.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn env_of(v: Option<&Value>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in v.and_then(Value::as_array).unwrap_or_default() {
        let p = pair.as_array().unwrap_or_default();
        let k = p
            .first()
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let val = p
            .get(1)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        match out.iter_mut().find(|(n, _)| *n == k) {
            Some(slot) => slot.1 = val,
            None => out.push((k, val)),
        }
    }
    out
}

fn pkg_out(p: Result<Option<Package>, Error>) -> String {
    match p {
        Ok(Some(p)) => format!(
            "OK {}",
            dump(
                &Value::Array(vec![
                    p.name.into(),
                    p.pname.into(),
                    p.version.into(),
                    p.patches.into()
                ]),
                STYLE
            )
        ),
        Ok(None) => "SKIP".into(),
        Err(_) => "FAIL".into(),
    }
}

fn cve_json(c: &Cve) -> Value {
    let nodes = c
        .nodes
        .iter()
        .map(|n| {
            let v = match &n.spec {
                Spec::Exact(s) => Value::from(s.as_str()),
                Spec::Ranges(b) => {
                    Value::Array(b.iter().map(|x| Value::from(x.as_str())).collect())
                }
            };
            Value::Array(vec![n.product.as_str().into(), v])
        })
        .collect();
    Value::Array(vec![c.id.as_str().into(), Value::Array(nodes)])
}

fn ok(v: Value) -> String {
    format!("OK {}", dump(&v, STYLE))
}

fn run(case: &Value) -> String {
    match text(case, "fn").as_str() {
        "ver" => ok(Value::from(
            match compare(&text(case, "a"), &text(case, "b")) {
                Ordering::Less => -1i64,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            },
        )),
        "split" => {
            let (p, v) = split_name(&text(case, "name"));
            ok(Value::Array(vec![
                p.into(),
                v.map_or(Value::Null, Value::from),
            ]))
        }
        "patches" => ok(Value::Array(
            patched_cves(&text(case, "text"))
                .into_iter()
                .map(Value::from)
                .collect(),
        )),
        "pkg" => pkg_out(package(&env_of(case.get("env")))),
        "drv" => pkg_out(parse_env(text(case, "text").as_bytes()).and_then(|e| package(&e))),
        "rec" => match reduce(case.get("item").unwrap_or(&Value::Null)) {
            Ok(Reduced::Keep(c)) => {
                let mut row = vec![Value::from(c.id.as_str()), Value::from(c.modified.as_str())];
                row.push(c.cvss.as_deref().map_or(Value::Null, Value::from));
                if let Value::Array(parts) = cve_json(&c) {
                    row.extend(parts.into_iter().skip(1));
                }
                ok(Value::Array(row))
            }
            Ok(Reduced::Skip) => "SKIP".into(),
            Err(_) => "FAIL".into(),
        },
        "feed" => {
            let piece = case.get("piece").and_then(Value::as_f64).unwrap_or(1.0) as usize;
            let mut src = InMemory::new(text(case, "text").into_bytes(), piece);
            match read_feed(&mut src) {
                Ok(f) => ok(Value::Array(vec![
                    Value::Array(f.cves.iter().map(cve_json).collect()),
                    Value::Array(f.unreadable.into_iter().map(Value::from).collect()),
                ])),
                Err(_) => "FAIL".into(),
            }
        }
        "scan" => {
            let go = || -> Result<Value, Error> {
                let mut db = Db::new();
                for r in case
                    .get("records")
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                {
                    match reduce(r) {
                        Ok(Reduced::Keep(c)) => db.put(c, Replace::Always),
                        Ok(Reduced::Skip) => {}
                        Err(_) => {
                            let id = r
                                .get("cve")
                                .and_then(|c| c.get("id"))
                                .and_then(Value::as_str);
                            db.remove(id.unwrap_or_default());
                        }
                    }
                }
                let mut pkgs = Vec::new();
                for e in case
                    .get("envs")
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                {
                    if let Some(p) = package(&env_of(Some(e)))? {
                        pkgs.push(p);
                    }
                }
                let hits = scan_as_vulnix(&db, &pkgs)?;
                let kept: Vec<(String, String)> = scan(&db, &pkgs)?
                    .into_iter()
                    .flat_map(|h| h.cves.into_iter().map(move |c| (h.name.clone(), c)))
                    .collect();
                for h in &hits {
                    for c in &h.cves {
                        if !kept.contains(&(h.name.clone(), c.clone())) {
                            eprintln!("place: {} {c}", h.name);
                        }
                    }
                }
                Ok(Value::Array(
                    hits.into_iter()
                        .map(|h| {
                            Value::Array(vec![
                                h.name.into(),
                                Value::Array(h.cves.into_iter().map(Value::from).collect()),
                            ])
                        })
                        .collect(),
                ))
            };
            match go() {
                Ok(v) => ok(v),
                Err(_) => "FAIL".into(),
            }
        }
        other => format!("unknown case {other}"),
    }
}

fn main() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in stdin.lock().lines() {
        let case = parse(line?.as_bytes()).unwrap_or(Value::Null);
        writeln!(out, "{}", run(&case))?;
    }
    Ok(())
}
