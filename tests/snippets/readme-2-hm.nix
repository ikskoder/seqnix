# README.md, nix block 2, written by tests/page_check.py (just snippets)
inputs:
{
  imports = [ inputs.seqnix.homeManagerModules.default ];
  services.seqnix = {
    enable = true;
    channels = { stable = "nixos-26.05"; unstable = "nixos-unstable"; };
    hints.update = "nix flake update && nixos-rebuild switch";
  };
}
