// Live check of the HTTP module: fetch <url> [head] prints the status, the
// address after redirects, the size and the SHA-256 of the body, or the
// error. Makes a real request: run it by hand, never from a test.
use seqnix::hash::{hex, sha256};
use seqnix::http::http_get;
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let url = args.next().unwrap_or_default();
    let body = args.next().as_deref() != Some("head");
    match http_get(&url, 60 << 20, Duration::from_secs(120), "*/*", body) {
        Ok(r) => println!(
            "{} {} {} bytes sha256 {}",
            r.status,
            r.url,
            r.data.len(),
            hex(&sha256(&r.data))
        ),
        Err(e) => println!("error: {e}"),
    }
}
