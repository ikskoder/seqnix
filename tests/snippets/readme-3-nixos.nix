# README.md, nix block 3, written by tests/page_check.py (just snippets)
inputs:
{
  imports = [ inputs.seqnix.nixosModules.default ];
  services.seqnix = {
    enable = true;
    failureNotifications = "wheel";            # or "everyone"
    channels = { stable = "nixos-26.05"; };
  };
}
