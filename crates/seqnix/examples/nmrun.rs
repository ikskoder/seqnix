// The name-match scan on real data without the network: feeds from a
// directory (nvdcve-2.0-<name>.json.gz), derivation files from another,
// the copy in a scratch cache directory.
//
//   nmrun <feeds dir> <drv dir> <cache dir> <now> <kev.json or ->
use seqnix::SourceError;
use seqnix::http::Resp;
use seqnix::json::{Style, Value, dump};
use seqnix::namematch::{Scan, run_scan};
use seqnix::time::parse_iso;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [feeds, drvs, cache, now, kev] = args.as_slice() else {
        return Err("usage: nmrun <feeds> <drvs> <cache> <now> <kev.json|->".into());
    };
    let kev = if kev == "-" {
        Value::Null
    } else {
        seqnix::json::parse(&std::fs::read(kev)?).unwrap_or(Value::Null)
    };
    let mut get = |url: &str, _: u64, _: std::time::Duration| -> Result<Resp, SourceError> {
        let name = url.rsplit('/').next().unwrap_or_default();
        Ok(match std::fs::read(PathBuf::from(feeds).join(name)) {
            Ok(data) => Resp {
                status: 200,
                data,
                url: url.into(),
                last_modified: String::new(),
                date: None,
            },
            Err(_) => Resp {
                status: 404,
                data: Vec::new(),
                url: url.into(),
                last_modified: String::new(),
                date: None,
            },
        })
    };
    let mut pause = |_: std::time::Duration| {};
    let mut progress = |_: &str| {};
    let mut s = Scan {
        until: std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(3600))
            .ok_or("clock")?,
        now: parse_iso(now).ok_or("bad time")?,
        cache: PathBuf::from(cache),
        kev: &kev,
        get: &mut get,
        plain_json: false,
        nix_store: "nix-store".into(),
        test_drvs: Some(PathBuf::from(drvs)),
        min_with_products: 10_000,
        pause: &mut pause,
        progress: &mut progress,
    };
    let mut roots = BTreeMap::new();
    roots.insert("current".to_string(), "/nix/store/x-system".to_string());
    let started = std::time::Instant::now();
    let v = run_scan(&roots, &mut s)?;
    eprintln!("{:?}", started.elapsed());
    let style = Style {
        ascii: true,
        spaced: true,
        sort_keys: true,
    };
    println!("{}", dump(&v, style));
    Ok(())
}
