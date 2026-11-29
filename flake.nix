{
  description = "seqnix: vulnerabilities that are a real threat to this NixOS machine, and nothing else";

  inputs.nixpkgs.url = "github:nixos/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: rec {
        seqnix = pkgs.callPackage ./nix/package.nix { };
        default = seqnix;
      });

      # `nix flake check`: the package (its build runs the selftest), the unit
      # tests, the offline scenarios against the binary, the pages in a
      # browser (tests/page_check.py), formatting with
      # the lints that refuse panics, and the Nix options against the settings
      # samples (nix/settings-check.nix), and the NixOS module's system
      # service in a VM (nix/vm-test.nix).
      checks = forAll (
        pkgs:
        let
          seqnix = pkgs.callPackage ./nix/package.nix { };
        in
        {
          package = seqnix;
          inherit (seqnix.passthru) unitTests tests pages lints;
          settings-rules = import ./nix/settings-check.nix { inherit pkgs; };
          # The Nix blocks of README.md and of the settings page, evaluated
          # with the modules (nix/snippet-check.nix).
          snippets = import ./nix/snippet-check.nix { inherit pkgs; };
          # The NixOS module's system service in a VM (needs KVM on the
          # machine that runs the checks; never part of the package).
          system-service = import ./nix/vm-test.nix { inherit pkgs self; };
        }
      );

      homeManagerModules.default = import ./nix/hm-module.nix;
      nixosModules.default = import ./nix/nixos-module.nix;
    };
}
