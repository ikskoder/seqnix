# Development recipes: the Rust toolchain, Python 3, curl and chromium, no Nix.
# Everything as it ships, inside the Nix build sandbox: nix flake check.

# The dev container's own recipes (audit, fetch, doctor), where it exists.
import? '.devcontainer/container.just'

default:
    @just --list

# The offline scenarios against the built tool: fixtures are generated per
# test, no network. Then the pages it writes in headless chromium
# (tests/page_check.py): a script error fails, which no scenario sees.
test:
    cargo build --quiet --locked --release --bin seqnix
    SEQNIX_TEST_TOOL="${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix" python3 -I tests/test_scenarios.py
    SEQNIX_TEST_TOOL="${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix" python3 -I tests/page_check.py

# Version comparison, constraint parsing, store-name parsing.
selftest:
    cargo run --quiet --locked --release --bin seqnix selftest

# Formatting, the lints that refuse panics, the unit tests.
rust:
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked

# The JSON reader against Python's json: JSONTestSuite's test_parsing files
# in .tmp/port/suite/, every feed copy in .tmp/port/feeds/ (state and cache
# files, raw downloads), and tens of thousands of numbers, strings and
# damaged documents made from them. Both copied there on the host.
port-json:
    #!/usr/bin/env bash
    set -euo pipefail
    d=.tmp/port/json
    ls .tmp/port/suite/y_*.json > /dev/null && ls .tmp/port/feeds/*.json > /dev/null || { echo "put JSONTestSuite's test_parsing files into .tmp/port/suite and feed copies into .tmp/port/feeds first" >&2; exit 2; }
    python3 -I tests/port/jdiff_gen.py "$d" .tmp/port/suite .tmp/port/feeds/*.json
    cargo run --quiet --locked --release --example jdiff < "$d/cases.txt" > "$d/rust.txt"
    cargo run --quiet --locked --release --example jdiff lossy < "$d/cases.txt" > "$d/rust-lossy.txt"
    n=$({ paste -d'\t' "$d/names.txt" "$d/expect.txt" "$d/rust.txt"; paste -d'\t' "$d/names.txt" "$d/expect-lossy.txt" "$d/rust-lossy.txt" | sed 's/^/lossy:/'; } | awk -F'\t' '$2 != $3' | tee "$d/differences.txt" | wc -l)
    echo "$(wc -l < "$d/cases.txt") cases, $n differences (listed in $d/differences.txt)"
    [ "$n" = 0 ]

# The Unicode tables are generated from Python's unicodedata: regenerate and
# fail when the committed file differs.
port-unicode:
    python3 -I tests/port/gen_unicode.py | diff -q - crates/seqnix/src/unicode_table.rs

# All of it, as the nix build runs it.
test-all: rust selftest test

# The phrase search of the wording check against Python's re with
# IGNORECASE, which it copies: every title and description of the tracker
# copies in .tmp/port/ (issues.json, feeds/state-issues.json) and 40 000
# made-up texts.
port-phrases:
    #!/usr/bin/env bash
    set -euo pipefail
    d=.tmp/port/phrases
    ls .tmp/port/issues.json .tmp/port/feeds/state-issues.json > /dev/null || { echo "put tracker copies (issues.json) into .tmp/port/ and .tmp/port/feeds/state-issues.json first" >&2; exit 2; }
    rm -rf "$d"
    python3 -I tests/port/phrase_gen.py "$d" .tmp/port/issues.json .tmp/port/feeds/state-issues.json
    cargo run --quiet --locked --release --example phrasediff < "$d/cases.txt" > "$d/rust.txt"
    python3 -I tests/port/compare.py "$d/cases.txt" "$d/expect.txt" "$d/rust.txt" "$d/differences.txt"

# The wording classifier's bounds measured again for one model, compared with
# another (tests/port/calibrate.py says what and when): a tracker copy and the
# tool's wording.json in .tmp/calibrate/ first. Every text goes to the
# provider under the key, and whatever runs this script holds the key: read
# its diff since the last measurement first. Run again to go on after a stop.
calibrate key model compare="" provider="gemini" url="":
    #!/usr/bin/env bash
    set -euo pipefail
    d=.tmp/calibrate
    ls "$d/issues.json" "$d/wording.json" > /dev/null || { echo "put the tool's issues.json and wording.json into $d first" >&2; exit 2; }
    python3 -I tests/port/calibrate.py set "$d" "$d/issues.json" "$d/wording.json"
    for m in {{ quote(model) }} {{ quote(compare) }}; do
        if [ -n "$m" ]; then python3 -I tests/port/calibrate.py score "$d" {{ quote(provider) }} {{ quote(key) }} "$m" {{ if url == "" { "" } else { "--url " + quote(url) } }}; fi
    done
    python3 -I tests/port/calibrate.py report "$d" {{ quote(model) }} {{ quote(compare) }} > "$d/report.txt"
    cat "$d/report.txt"

# Local time against glibc as Python 3.13 reads it: every zone of the system's
# zoneinfo and made-up rules, each change to the second.
port-tz:
    #!/usr/bin/env bash
    set -euo pipefail
    d="$PWD/.tmp/port/tz"
    rm -rf "$d"
    mkdir -p "$d"
    python3 -I tests/port/tz_gen.py "$d"
    cargo run --quiet --locked --release --example tzdiff < "$d/cases.txt" > "$d/rust.txt"
    python3 -I tests/port/compare.py "$d/cases.txt" "$d/expect.txt" "$d/rust.txt" "$d/differences.txt"

# The name-match scan (crates/nvdscan) against vulnix 1.12.4's own code:
# versions, store names, derivation files, packages, patches, NVD records,
# feed documents and scans, from real records and derivation files plus
# damaged copies. Copied into .tmp/port/nvd/ on the host: the `vulnix`
# package of vulnix 1.12.4 as vulnix-src/vulnix, the NVD `modified` feed as
# feeds/nvdcve-2.0-modified.json.gz, the system's .drv files into drv/.
port-nvd:
    #!/usr/bin/env bash
    set -euo pipefail
    n=.tmp/port/nvd
    d=$n/diff
    [ -d "$n/vulnix-src/vulnix" ] && [ -s "$n/feeds/nvdcve-2.0-modified.json.gz" ] && ls "$n/drv/"*.drv > /dev/null || { echo "put vulnix-src, the modified feed and drv/ into $n first (see the comment of this recipe)" >&2; exit 2; }
    rm -rf "$d"
    python3 -I tests/port/nvd_gen.py "$d" "$n/vulnix-src" "$n/feeds/nvdcve-2.0-modified.json.gz" "$n/drv"
    cargo run --quiet --locked --release -p nvdscan --example nvddiff < "$d/cases.txt" > "$d/rust.txt"
    python3 -I tests/port/compare.py "$d/cases.txt" "$d/expect.txt" "$d/rust.txt" "$d/differences.txt"

# Acceptance against a real vulnix run on this machine: in .tmp/port/nvd/
# the six yearly feeds vulnix reads (feeds/), the closure as paths.tsv
# (store path, TAB, the file name of the .drv vulnix would read, or -), the
# .drv files (drv/), vulnix's JSON output (vulnix.json) and vulnix-src.
nvd-accept:
    #!/usr/bin/env bash
    set -euo pipefail
    n=.tmp/port/nvd
    y=$(date -u +%Y)
    f=$(for i in 5 4 3 2 1 0; do printf '%s,' "$n/feeds/nvdcve-2.0-$((y - i)).json.gz"; done)
    cargo run --quiet --locked --release -p nvdscan --example accept "${f%,}" "$n/paths.tsv" "$n/drv" "$n/rust-packages.txt" > "$n/rust.txt"
    python3 -I tests/port/nvd_accept.py "$n"

# Screenshots of the report on a made-up state (tests/report_fixture.py), in
# .tmp/shot/: the list, one opened card, the same in dark, a narrow window.
# `just report-shot fast` skips the Rust build and puts report.css and
# report.js from disk into the last built report (tests/report_splice.py),
# so a change of the look takes a second. Headless chromium, offline.
report-shot mode="":
    #!/usr/bin/env bash
    set -euo pipefail
    d="$PWD/.tmp/shot"
    now=2026-11-14T12:00:00Z
    bin="${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix"
    if [ "{{ mode }}" = fast ]; then
        [ -s "$d/state/report.html" ] || { echo "no report built yet: run just report-shot first" >&2; exit 2; }
        python3 -I tests/report_splice.py "$d/state/report.html" report.js report.css
    else
        cargo build --quiet --locked --release --bin seqnix
        rm -rf "$d"
        mkdir -p "$d"
        python3 -I tests/report_fixture.py "$d/state" "$now" > /dev/null
        echo '{}' > "$d/config.json"
        SEQNIX_STATE="$d/state" SEQNIX_CACHE="$d/cache" SEQNIX_CONFIG="$d/config.json" SEQNIX_TEST_NOW="$now" TZ=UTC "$bin" html > /dev/null
    fi
    # Offline (the container has a network, the report needs none), one
    # window at a time, console output kept: a script error or a CSP refusal
    # does not show in a picture, so either one fails the recipe.
    shot() {
        local name="$1" size="$2" frag="$3"; shift 3
        rm -rf "$d/profile"
        chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --no-default-browser-check \
            --disable-background-networking --disable-component-update --disable-sync --disable-breakpad \
            --host-resolver-rules="MAP * ~NOTFOUND" --force-device-scale-factor=1 --hide-scrollbars \
            --enable-logging=stderr --v=0 --virtual-time-budget=3000 \
            --user-data-dir="$d/profile" --window-size="$size" "$@" \
            --screenshot="$d/$name.png" "file://$d/state/report.html$frag" > "$d/$name.log" 2>&1 \
            || { cat "$d/$name.log" >&2; exit 1; }
        [ -s "$d/$name.png" ] || { echo "no screenshot $name" >&2; exit 1; }
        if grep -E "Uncaught|Refused to|TypeError|ReferenceError|SyntaxError" "$d/$name.log" >&2; then
            echo "report-shot: the page logged an error ($name), see above" >&2
            exit 1
        fi
    }
    shot list 1280,1800 ""
    # A page opened at a finding scrolls to it, and headless chromium then
    # paints only what is in the window: the windows are taller than the page.
    shot card 1280,2600 "#SQ-0001"
    shot family 1280,2800 "#SQ-0003"
    # An engine family with one program here: the row names the engine.
    shot family-one 1280,2800 "#SQ-0019"
    shot dark 1280,2800 "#SQ-0006" --force-dark-mode
    shot narrow 420,5200 "#SQ-0001"
    shot low 1280,2600 "#SQ-0015"
    shot closed 1280,2600 "#SQ-0016"
    # The update wait of a package with several lines, dark: grey rows, programs per release.
    shot lines 1280,2800 "#SQ-0007" --force-dark-mode
    # The row of an open finding stays at the top while its card scrolls under it.
    python3 -I tests/report_scrolled.py "file://$d/state/report.html#SQ-0001" "$d/sticky.png" 1280 700 450 > /dev/null
    # The view by program, and one program opened.
    shot programs 1280,2600 "#programs"
    python3 -I tests/report_scrolled.py "file://$d/state/report.html#programs" "$d/program.png" 1280 900 300 --click app-chat-desktop > /dev/null
    ls "$d"/*.png

# A live look at both pages while their CSS and JS change: the pages
# report-shot and settings-shot built from made-up state, spliced again with
# the files on disk within a second of a change (tests/report_splice.py, as
# the fast shots do). Open the printed files in a browser and reload after a
# change; a change of the Rust code needs `just report-shot` (or
# settings-shot) once, the loop goes on. Ctrl-C stops it. `just preview real`
# does the same with the report of a copy of real state in .tmp/real/.
preview mode="":
    #!/usr/bin/env bash
    set -euo pipefail
    r=.tmp/shot/state/report.html
    s=.tmp/shot-settings
    if [ "{{ mode }}" = real ]; then
        # A copy of the machine's own state, made on the host (the container
        # cannot read it): state/ and config.json in .tmp/real/. The report
        # is made from it by this tree's binary, no network, no check.
        d="$PWD/.tmp/real"
        [ -d "$d/state" ] && [ -s "$d/config.json" ] || { echo "no copy in $d: copy the state directory to $d/state and the settings file to $d/config.json on the host" >&2; exit 2; }
        cargo build --quiet --locked --release --bin seqnix
        SEQNIX_STATE="$d/state" SEQNIX_CACHE="$d/cache" SEQNIX_CONFIG="$d/config.json" "${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix" html > /dev/null
        r="$d/state/report.html"
    fi
    [ -s "$r" ] || just report-shot > /dev/null
    [ -s "$s/good/settings.html" ] || just settings-shot > /dev/null
    echo "report:   $r (add #SQ-0001 to open one finding)"
    echo "settings: $s/good/settings.html, $s/bad/settings.html, $s/none/settings.html"
    src=crates/seqnix/src
    last=
    while :; do
        now=$(cat "$src/base.js" "$src/report.js" "$src/report.css" "$src/settings.js" "$src/settings.css" | cksum)
        if [ "$now" != "$last" ]; then
            python3 -I tests/report_splice.py "$r" report.js report.css > /dev/null
            for n in none good bad; do
                python3 -I tests/report_splice.py "$s/$n/settings.html" settings.js report.css settings.css > /dev/null
            done
            echo "pages updated $(date +%T)"
            last=$now
        fi
        sleep 0.5
    done

# The settings page of the project's website (docs/index.html, published by
# GitHub Pages from each release): the page this tree builds, written whole
# or not at all. The unit test settings::tests::website_page_is_current fails
# until this has run after a change of the page.
web-page:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --quiet --locked --release --bin seqnix
    mkdir -p docs
    tmp=$(mktemp docs/.index.html.XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    "${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix" settings --web > "$tmp"
    chmod 644 "$tmp"
    mv "$tmp" docs/index.html
    : > docs/.nojekyll
    echo "docs/index.html: $(wc -c < docs/index.html) bytes"

# docs/demo.html, the demo report of the project's website: the state of
# tests/demo_fixture.py (a desktop as it stood on 2026-11-29) through the
# report, after any change of the report or of that state. page_check fails
# until it has run.
demo-page:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --quiet --locked --release --bin seqnix
    d=$(mktemp -d "${TMPDIR:-/tmp}/demo-page.XXXXXX")
    trap 'rm -rf "$d"' EXIT
    python3 -I tests/demo_fixture.py "$d/state" > /dev/null
    echo '{}' > "$d/config.json"
    env -u SEQNIX_SHARED_STATE -u SEQNIX_ROLE SEQNIX_STATE="$d/state" SEQNIX_CACHE="$d/cache" SEQNIX_CONFIG="$d/config.json" \
        SEQNIX_TEST_NOW=2026-11-29T16:00:00Z SEQNIX_TEST_DEMO=1 TZ=UTC "${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix" html > /dev/null
    install -m 644 "$d/state/report.html" docs/demo.html
    echo "docs/demo.html: $(wc -c < docs/demo.html) bytes"

# What one check costs on data of a real machine's size, offline (tests/measure.py):
# time, CPU, memory peak, disk written, state and cache sizes of a first check,
# the next day's and a retry. Synthetic names, real sizes.
measure:
    cargo build --quiet --locked --release --bin seqnix
    SEQNIX_TEST_TOOL="${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix" python3 -I tests/measure.py

# What the settings page writes for home-manager and the NixOS module, kept in
# tests/snippets/ for the flake check `snippets`, which evaluates them with the
# modules: run after a change of what the page writes.
snippets:
    cargo build --quiet --locked --release --bin seqnix
    SEQNIX_UPDATE_SNIPPETS=1 SEQNIX_TEST_TOOL="${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix" python3 -I tests/page_check.py

# Screenshots of the settings page in .tmp/shot-settings/: no settings, made-up
# settings, settings with mistakes, dark. Then the page's self-test (the
# samples of settings.rs through the page's own checks), which must log that
# every sample passed. `just settings-shot fast`: CSS and JS from disk, no build.
settings-shot mode="":
    #!/usr/bin/env bash
    set -euo pipefail
    d="$PWD/.tmp/shot-settings"
    now=2026-11-14T12:00:00Z
    bin="${CARGO_TARGET_DIR:-$PWD/target}/release/seqnix"
    if [ "{{ mode }}" != fast ]; then
        cargo build --quiet --locked --release --bin seqnix
        rm -rf "$d"
    elif [ ! -s "$d/good/settings.html" ]; then
        echo "no settings page built yet: run just settings-shot first" >&2
        exit 2
    fi
    mkdir -p "$d/cfg" "$d/home/nixos-config"
    # The lock file of the good settings: the system's nixpkgs is nixpkgs_2,
    # as Nix names it when a dependency brings its own nixpkgs.
    printf '%s\n' '{"version": 7, "root": "root", "nodes": {"root": {"inputs": {"nixpkgs": "nixpkgs_2", "nixpkgs-unstable": "nixpkgs-unstable", "home-manager": "home-manager", "nixpkgs-old": "nixpkgs"}},' \
        '"nixpkgs_2": {"original": {"type": "github", "owner": "NixOS", "repo": "nixpkgs", "ref": "nixos-26.05"}, "locked": {"rev": "0123456789abcdef0123456789abcdef01234567", "lastModified": 1763380800}},' \
        '"nixpkgs-unstable": {"original": {"type": "github", "owner": "NixOS", "repo": "nixpkgs", "ref": "nixos-unstable"}, "locked": {"rev": "89abcdef0123456789abcdef0123456789abcdef", "lastModified": 1763899200}},' \
        '"home-manager": {"inputs": {"nixpkgs": ["nixpkgs"]}, "original": {"type": "github", "owner": "nix-community", "repo": "home-manager"}, "locked": {"lastModified": 1763726400}},' \
        '"nixpkgs": {"original": {"type": "github", "owner": "NixOS", "repo": "nixpkgs", "ref": "nixos-25.11"}, "locked": {"lastModified": 1760000000}}}}' > "$d/home/nixos-config/flake.lock"
    printf '%s\n' '{"channels": {"stable": "nixos-26.05", "unstable": "nixos-unstable"}, "lock_file": "~/nixos-config/flake.lock",' \
        '"lock_inputs": {"stable": "nixpkgs", "unstable": "nixpkgs-unstable"},' \
        '"hints": {"update": "nix flake update && nixos-rebuild switch", "kernel": "", "urgent": ""},' \
        '"classifier": {"provider": "gemini", "model": "", "url": "", "key_file": "~/.config/seqnix/classifier.key", "threshold": 0.9},' \
        '"ignore": [{"key": "T:NIXPKGS-2026-0001:foo", "level": "high", "reason": "the program is never started here"}]}' > "$d/cfg/good.json"
    printf '%s\n' '{"channels": {"Stable": "nixos-26.05", "in": "nixos-unstable"}, "lock_inputs": {"stable": "nixpkgs"},' \
        '"classifier": {"provider": "local", "url": "http://127.0.0.1:99999/x", "key_file": "/nix/store/x-key", "threshold": 0.3, "max_per_run": 50}}' > "$d/cfg/bad.json"
    # Lock inputs that seqnix accepts but that cost the pin advice: the notes under them.
    printf '%s\n' '{"channels": {"stable": "nixos-26.05", "old": "nixos-26.05"}, "lock_file": "~/nixos-config/flake.lock",' \
        '"lock_inputs": {"stable": "nixpkgs", "unstable": "nixpkgs-unstable", "extra": "nixpkgs-2", "old": "nixpkgs-old", "hm": "home-manager"}}' > "$d/cfg/notes.json"
    page() {
        local name="$1" cfg="$2"
        if [ "{{ mode }}" = fast ]; then
            python3 -I tests/report_splice.py "$d/$name/settings.html" settings.js report.css settings.css
        else
            mkdir -p "$d/$name"
            SEQNIX_STATE="$d/$name" SEQNIX_CACHE="$d/cache" SEQNIX_CONFIG="$cfg" HOME="$d/home" SEQNIX_TEST_NOW="$now" TZ=UTC "$bin" settings > /dev/null
        fi
    }
    page none ""
    page good "$d/cfg/good.json"
    page bad "$d/cfg/bad.json"
    page notes "$d/cfg/notes.json"
    shot() {
        local name="$1" size="$2" url="$3"; shift 3
        rm -rf "$d/profile"
        chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --no-default-browser-check \
            --disable-background-networking --disable-component-update --disable-sync --disable-breakpad \
            --host-resolver-rules="MAP * ~NOTFOUND" --force-device-scale-factor=1 --hide-scrollbars \
            --enable-logging=stderr --v=0 --virtual-time-budget=3000 \
            --user-data-dir="$d/profile" --window-size="$size" "$@" \
            --screenshot="$d/$name.png" "$url" > "$d/$name.log" 2>&1 \
            || { cat "$d/$name.log" >&2; exit 1; }
        [ -s "$d/$name.png" ] || { echo "no screenshot $name" >&2; exit 1; }
        if grep -E "Uncaught|Refused to|TypeError|ReferenceError|SyntaxError" "$d/$name.log" >&2; then
            echo "settings-shot: the page logged an error ($name), see above" >&2
            exit 1
        fi
    }
    shot none 1280,1700 "file://$d/none/settings.html"
    shot good 1280,2300 "file://$d/good/settings.html"
    shot bad 1280,2300 "file://$d/bad/settings.html"
    shot notes 1280,1200 "file://$d/notes/settings.html"
    shot dark 1280,1700 "file://$d/good/settings.html" --force-dark-mode
    shot narrow 420,2400 "file://$d/bad/settings.html"
    shot selftest 400,300 "file://$d/none/settings.html#selftest"
    # The same on a dark system: the reader's choice of colours must win there too.
    shot selftest-dark 400,300 "file://$d/none/settings.html#selftest" --force-dark-mode
    grep -q "settings selftest: [0-9]* samples ok" "$d/selftest-dark.log" \
        || { cat "$d/selftest-dark.log" >&2; echo "settings-shot: the self-test did not pass on a dark system" >&2; exit 1; }
    # As many samples as the page carries, and not a handful (a page without
    # its samples would pass nothing).
    want=$(python3 -I -c 'import json,re,sys; h=open(sys.argv[1]).read(); print(len(json.loads(re.search(r"id=\"data\">(.*?)</script>", h, re.S).group(1))["samples"]))' "$d/none/settings.html")
    n=$(grep -o "settings selftest: [0-9]* samples ok" "$d/selftest.log" | grep -o "[0-9]*" || true)
    [ -n "$n" ] && [ "$n" -ge 30 ] && [ "$n" = "$want" ] \
        || { cat "$d/selftest.log" >&2; echo "settings-shot: the self-test passed ${n:-no} samples, the page has $want" >&2; exit 1; }
    echo "settings selftest: $n samples ok"
    ls "$d"/*.png
