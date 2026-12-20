// The acceptance run against vulnix: feeds (packed .json.gz, unpacked by
// gzip), the closure as `path<TAB>drv file name` lines (`-` for none), the
// directory holding those .drv files. Prints `name<TAB>CVE CVE...` per hit,
// as vulnix's JSON output gives name and affected_by, scanned as vulnix
// scans; the count of hits the places of the nodes leave out goes to
// stderr.
use nvdscan::Error;
use nvdscan::drv::{package_as_vulnix as package, parse_env};
use nvdscan::feed::{Pieces, read_feed};
use nvdscan::nvd::{Db, Replace, scan, scan_as_vulnix};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

struct Gz(std::process::ChildStdout);

impl Pieces for Gz {
    fn next_piece(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut buf = vec![0u8; 1 << 20];
        let mut n = 0usize;
        while n < buf.len() {
            let got = self
                .0
                .read(buf.get_mut(n..).unwrap_or_default())
                .map_err(|_| Error("read".into()))?;
            if got == 0 {
                break;
            }
            n = n.saturating_add(got);
        }
        buf.truncate(n);
        Ok((n > 0).then_some(buf))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [feeds, paths, drvs, pkgs_out] = args.as_slice() else {
        return Err("usage: accept <feed.json.gz,...> <paths.tsv> <drv dir> <packages out>".into());
    };
    let mut db = Db::new();
    let started = std::time::Instant::now();
    for f in feeds.split(',') {
        let mut child = Command::new("gzip")
            .args(["-dc", f])
            .stdout(Stdio::piped())
            .spawn()?;
        let out = child.stdout.take().ok_or("no output")?;
        let feed = read_feed(&mut Gz(out))?;
        child.wait()?;
        eprintln!(
            "{f}: {} records, {} skipped, {:?}",
            feed.cves.len(),
            feed.skipped,
            started.elapsed()
        );
        for c in feed.cves {
            db.put(c, Replace::Always);
        }
    }
    let saved = db.save(&nvdscan::json::Value::Null);
    eprintln!("copy: {} records, {} bytes", db.len(), saved.len());
    let mut packages = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in std::fs::read_to_string(paths)?.lines() {
        let Some((_, d)) = line.split_once('\t') else {
            continue;
        };
        if d == "-" || !d.ends_with(".drv") {
            continue;
        }
        if !seen.insert(d.to_string()) {
            // vulnix adds each path's deriver; a set keeps one.
        }
        let text = std::fs::read(format!("{drvs}/{d}"))?;
        let env = parse_env(&text)?;
        if let Some(p) = package(&env)? {
            packages.push(p);
        }
    }
    let mut listed: Vec<String> = packages
        .iter()
        .map(|p| format!("{}\t{}", p.name, p.patches))
        .collect();
    listed.sort();
    listed.dedup();
    std::fs::write(pkgs_out, listed.join("\n") + "\n")?;
    let hits = scan_as_vulnix(&db, &packages)?;
    let placed: usize = scan(&db, &packages)?.iter().map(|h| h.cves.len()).sum();
    let all: usize = hits.iter().map(|h| h.cves.len()).sum();
    eprintln!(
        "{} packages, {} hits, {} package-CVE pairs left out for being about other systems, {:?}",
        packages.len(),
        hits.len(),
        all.saturating_sub(placed),
        started.elapsed()
    );
    let mut out = std::io::stdout().lock();
    for h in hits {
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            h.name,
            h.pname,
            h.version,
            h.cves.join(" ")
        )?;
    }
    Ok(())
}
