# The settings page's result for nixos, written by tests/page_check.py (just snippets)
{
services.seqnix = {
  enable = true;
  failureNotifications = "wheel";
  channels = {
    stable = "nixos-26.05";
    unstable = "nixos-unstable";
  };
  lockFile = "/home/alice/nixos-config/flake.lock";
  lockInputs = {
    stable = "nixpkgs";
    unstable = "nixpkgs-unstable";
  };
  hints = {
    update = "nix flake update && nixos-rebuild switch";
  };
  trackerReconcileDays = 7;
  nvd = false;
  strictPrivacy = true;
  reportLevels = [ "critical" "high" ];
  updateDelayDays = 3;
  classifier = {
    provider = "gemini";
    keyFile = "/etc/seqnix/classifier.key";
  };
  interval = "6h";
};
}
