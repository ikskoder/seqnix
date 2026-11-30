# The command, built only if the unit tests, the selftest and the offline
# scenarios pass.
#
# The matching code is the part that fails silently when it is wrong (a version
# judged "unaffected" simply produces no finding), so a broken comparison must
# fail the build, not show up months later as a missed alert.
#
# Five derivations and a wrapper. The binary does not depend on the settings,
# so an edit of `channels` writes a new wrapper and compiles nothing, and it
# does not depend on curl either: the unit tests, which run a real curl, are a
# derivation of their own, so a curl or openssl update reruns them without
# compiling the binary again. The scenarios run the binary itself, with the
# programs it needs on PATH, and the wrapper names both, so `nixos-rebuild`
# cannot install a binary whose tests failed. They depend on the user's
# nixpkgs (curl, gzip, the compiler), so they run on every machine that
# builds the package.
#
# The page check (a real browser opening the pages the binary writes) is for
# `nix flake check` only, never a dependency of the wrapper: the pages are the
# binary's own static HTML and script, which a release has passed already, and
# making every installation download a browser at every nixpkgs update would
# cost each user hundreds of megabytes for a check that was done before.
{
  lib,
  stdenv,
  rustPlatform,
  clippy,
  rustfmt,
  python3,
  writeShellApplication,
  runCommand,
  curl,
  gzip,
  brotli,
  libnotify,
  wl-clipboard,
  # `seqnix export --copy` puts the text on the Wayland clipboard with
  # wl-copy; without it the text is printed instead.
  withClipboard ? true,
  chromium,
  makeFontsConf,
  dejavu_fonts,
  # Path to a JSON file with machine settings, baked in as the default.
  configFile ? null,
  # The NixOS module's system service writes its results there: users read
  # them, and `seqnix check` is the service's.
  sharedState ? null,
}:

# Each HTTP request is a curl process, with options curl 8.3 brought.
assert lib.assertMsg (lib.versionAtLeast curl.version "8.3") "seqnix needs curl 8.3 or newer, this nixpkgs has ${curl.version}.";
# Built for another platform, the tests could not run and would be skipped
# without a word.
assert lib.assertMsg (stdenv.buildPlatform.canExecute stdenv.hostPlatform) "seqnix is not built for another platform: its tests could not run there.";

let
  version = "0.1.3";

  # The Rust workspace and nothing else: an edit of the docs, the scenarios
  # or the nix code does not recompile.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      # The website's copy of the settings page, which a unit test compares
      # with the page this build makes.
      ../docs/index.html
    ];
  };

  # The workspace uses no crate from crates.io: the lock names its own
  # members only, so there is nothing to download.
  cargoLock.lockFile = ../Cargo.lock;

  # The programs the tool runs, by absolute path, so a dependency missing here
  # is not hidden by the system's copy on PATH.
  programs = {
    SEQNIX_CURL = lib.getExe' curl "curl";
    SEQNIX_GZIP = lib.getExe' gzip "gzip";
    SEQNIX_BROTLI = lib.getExe' brotli "brotli";
    SEQNIX_NOTIFY_SEND = lib.getExe' libnotify "notify-send";
  };

  unwrapped = rustPlatform.buildRustPackage {
    pname = "seqnix-unwrapped";
    inherit version src cargoLock;

    # The unit tests are `unitTests` below: here nothing but the compiler.
    doCheck = false;

    doInstallCheck = true;
    installCheckPhase = ''
      runHook preInstallCheck
      HOME="$TMPDIR" "$out/bin/seqnix" selftest
      runHook postInstallCheck
    '';

    meta = {
      mainProgram = "seqnix";
      license = lib.licenses.mit;
    };
  };

  # The unit tests: a stand-in curl, nix-store and shell scripts, real curl
  # against servers on loopback, files under HOME.
  unitTests = rustPlatform.buildRustPackage {
    pname = "seqnix-unit-tests";
    inherit version src cargoLock;
    auditable = false;
    nativeBuildInputs = [ curl ];
    buildPhase = ''
      runHook preBuild
      export HOME="$TMPDIR"
      cargo test --release --locked --offline
      runHook postBuild
    '';
    doCheck = false;
    installPhase = ''
      touch "$out"
    '';
  };

  # The scenarios, against the binary, with the programs on PATH the way
  # the scenarios expect (they put their own notify-send first).
  tests = runCommand "seqnix-scenarios-${version}" { nativeBuildInputs = [ python3 curl gzip ]; } ''
    export HOME="$TMPDIR"
    mkdir -p work/tests
    cp ${../tests/test_scenarios.py} work/tests/test_scenarios.py
    SEQNIX_TEST_TOOL=${unwrapped}/bin/seqnix python3 -I work/tests/test_scenarios.py
    touch "$out"
  '';

  # The report and the settings page in a real browser (tests/page_check.py):
  # every finding and program opened, every button pressed, and any script
  # error or refusal of the page's own policy fails. The scenarios only read
  # the HTML: a page that throws passes them and shows the reader nothing.
  # Chromium aborts on its first text without a fontconfig file (the build
  # sandbox has none): one plain font family is enough for the check.
  pages = runCommand "seqnix-pages-${version}" {
    nativeBuildInputs = [ python3 ];
    FONTCONFIG_FILE = makeFontsConf { fontDirectories = [ dejavu_fonts ]; };
  } ''
    export HOME="$TMPDIR"
    mkdir -p work/tests
    cp ${../tests/page_check.py} work/tests/page_check.py
    cp ${../tests/report_fixture.py} work/tests/report_fixture.py
    cp ${../tests/demo_fixture.py} work/tests/demo_fixture.py
    mkdir -p work/docs
    cp ${../docs/demo.html} work/docs/demo.html
    cp -r ${../tests/snippets} work/tests/snippets
    cp ${../README.md} work/README.md
    SEQNIX_TEST_TOOL=${unwrapped}/bin/seqnix SEQNIX_CHROMIUM=${lib.getExe chromium} python3 -I work/tests/page_check.py
    touch "$out"
  '';

  # Formatting and the lints that refuse panics, for `nix flake check` only:
  # the package build must not fail on a newer compiler's new warnings.
  lints = rustPlatform.buildRustPackage {
    pname = "seqnix-lints";
    inherit version src cargoLock;
    auditable = false;
    nativeBuildInputs = [
      clippy
      rustfmt
    ];
    buildPhase = ''
      runHook preBuild
      cargo fmt --all --check
      cargo clippy --locked --offline --all-targets -- -D warnings
      runHook postBuild
    '';
    doCheck = false;
    installPhase = ''
      touch "$out"
    '';
  };
in
(writeShellApplication {
  name = "seqnix";
  # nix-store is deliberately not here: the tool calls the one from
  # /run/current-system, which always matches the running daemon. xdg-open
  # (for `html --open`) is the desktop's own.
  runtimeInputs = lib.optional withClipboard wl-clipboard;
  text = ''
    # built only if the unit tests and the scenarios pass: ${unitTests} ${tests}
    ${lib.concatStrings (lib.mapAttrsToList (name: path: "export ${name}=${path}\n") (removeAttrs programs [ "SEQNIX_NOTIFY_SEND" ]))}
    # Set from outside only on purpose (the NixOS VM test's stand-in).
    export SEQNIX_NOTIFY_SEND="''${SEQNIX_NOTIFY_SEND:-${programs.SEQNIX_NOTIFY_SEND}}"
    ${lib.optionalString (configFile != null) ''export SEQNIX_CONFIG="''${SEQNIX_CONFIG:-${configFile}}"''}
    ${lib.optionalString (sharedState != null) ''export SEQNIX_SHARED_STATE="''${SEQNIX_SHARED_STATE:-${sharedState}}"''}
    exec ${unwrapped}/bin/seqnix "$@"
  '';
})
// {
  passthru = {
    inherit
      unwrapped
      unitTests
      tests
      pages
      lints
      ;
  };
}
