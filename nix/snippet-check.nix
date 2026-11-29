# `nix flake check`: every block of Nix code a reader is told to paste is
# evaluated against the modules, so an example that no longer builds fails
# here and not in a reader's nixos-rebuild. The blocks are the `nix` code
# blocks of README.md and what the settings page writes for home-manager and
# for the NixOS module (tests/snippets/, kept equal to the page by
# tests/page_check.py). Each is read at evaluation time (no import from a
# derivation), evaluated with the module it is meant for, and its unit and
# the seqnix assertions are forced.
{ pkgs }:

let
  inherit (pkgs) lib;
  system = pkgs.stdenv.hostPlatform.system;

  modules = {
    hm = ./hm-module.nix;
    nixos = ./nixos-module.nix;
  };
  inputs.seqnix = {
    homeManagerModules.default = modules.hm;
    nixosModules.default = modules.nixos;
  };

  # home-manager is no input of this flake: the few options its module sets
  # are declared here, loosely, so the module's own options, types and
  # assertions are what is judged.
  hmStub =
    { lib, ... }:
    {
      options = {
        assertions = lib.mkOption {
          type = lib.types.listOf lib.types.unspecified;
          default = [ ];
        };
        home.packages = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default = [ ];
        };
        systemd = lib.mkOption {
          type = lib.types.anything;
          default = { };
        };
      };
    };

  failing = assertions: map (a: a.message) (builtins.filter (a: !a.assertion) assertions);

  # The unit that checks has its memory bounds, as plain values (a priority
  # left unresolved would be a set here).
  limited =
    service:
    lib.optional (
      !(builtins.isString (service.MemoryHigh or null) && builtins.isString (service.MemoryMax or null))
    ) "the checking unit has no memory bounds";

  # The module's unit forced to text (store paths as paths, nothing built),
  # then its failed assertions: a list of messages, empty when it holds.
  judgeHm =
    module:
    let
      cfg =
        (lib.evalModules {
          modules = [
            modules.hm
            hmStub
            module
            { _module.args.pkgs = pkgs; }
          ];
        }).config;
    in
    builtins.seq (builtins.toJSON cfg.systemd) (
      failing cfg.assertions ++ limited (cfg.systemd.user.services.seqnix.Service or { })
    );
  judgeNixos =
    module:
    let
      cfg =
        (import (pkgs.path + "/nixos/lib/eval-config.nix") {
          inherit system;
          modules = [
            modules.nixos
            module
            { system.stateVersion = "26.05"; }
          ];
        }).config;
    in
    builtins.seq (builtins.toJSON (nixosUnits cfg)) (
      builtins.filter (m: lib.hasInfix "seqnix" m) (failing cfg.assertions)
      ++ limited (cfg.systemd.services.seqnix.serviceConfig or { })
    );
  # Every unit of the module, system and user, with what it runs and its
  # environment: an option without a default that a unit uses is forced here.
  nixosUnits =
    cfg:
    let
      own = lib.filterAttrs (n: _: lib.hasPrefix "seqnix" n);
      unit = u: {
        inherit (u) environment serviceConfig script path unitConfig;
      };
    in
    {
      services = lib.mapAttrs (_: unit) (own cfg.systemd.services);
      user = lib.mapAttrs (_: unit) (own cfg.systemd.user.services);
      timers = lib.mapAttrs (_: t: t.timerConfig) (own cfg.systemd.timers // own cfg.systemd.user.timers);
      paths = lib.mapAttrs (_: p: p.pathConfig) (own cfg.systemd.user.paths);
    };

  # The blocks, as whole Nix files written by tests/page_check.py (which
  # fails when README.md or the page no longer gives what is kept here):
  # read at evaluation time from the repository, no import from a derivation.
  dir = ../tests/snippets;
  files = builtins.attrNames (lib.filterAttrs (n: t: t == "regular" && lib.hasSuffix ".nix" n) (builtins.readDir dir));
  kindOf = name: lib.last (lib.splitString "-" (lib.removeSuffix ".nix" name));

  judgeFile =
    name:
    let
      v = import (dir + "/${name}");
      kind = kindOf name;
      named = map (m: "${name}: ${m}");
    in
    if name == "page-hm.nix" then
      named (judgeHm v)
    else if name == "page-nixos.nix" then
      named (judgeNixos v)
    else if kind == "input" then
      lib.optional (v.inputs.seqnix.url != "github:ikskoder/seqnix") "${name}: the flake input names another repository"
    else if kind == "hm" then
      named (judgeHm (v inputs))
    else if kind == "nixos" then
      named (judgeNixos (v inputs))
    else if kind == "part" then
      # A part of the settings, shown for home-manager.
      named (judgeHm (lib.recursiveUpdate v { services.seqnix.enable = true; }))
    else
      [ "${name}: a snippet of a kind this check does not know" ];

  problems = lib.concatMap judgeFile files;
  counted = builtins.length (builtins.filter (lib.hasPrefix "readme-") files);
in
pkgs.runCommand "seqnix-snippets"
  {
    inherit counted;
    problemsJSON = builtins.toJSON problems;
    nProblems = toString (builtins.length problems);
  }
  ''
    if [ "$counted" -lt 5 ]; then
      echo "snippets: only $counted nix blocks found in README.md" >&2
      exit 1
    fi
    if [ "$nProblems" != 0 ]; then
      echo "snippets: blocks a reader is told to paste do not evaluate cleanly:" >&2
      printf '%s\n' "$problemsJSON" >&2
      exit 1
    fi
    echo "$counted README blocks and 2 settings page results evaluate with the modules" > $out
  ''
