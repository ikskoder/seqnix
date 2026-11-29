# README.md, nix block 5, written by tests/page_check.py (just snippets)
{
services.seqnix = {
  lockFile = "~/nixos-config/flake.lock";
  lockInputs = {
    stable = "nixpkgs";
    unstable = "nixpkgs-unstable";
  };
};
}
