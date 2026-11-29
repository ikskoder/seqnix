# home-manager module: `services.seqnix.enable = true;`
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.seqnix;
  common = import ./common.nix { inherit lib pkgs; };
in
{
  options.services.seqnix = common.options;

  config = lib.mkIf cfg.enable {
    assertions = common.assertions cfg;

    home.packages = [ (common.package cfg) ];

    systemd.user.services.seqnix = {
      Unit = {
        Description = "Check installed packages against exploited vulnerabilities";
        OnFailure = [ "seqnix-failed.service" ];
      };
      Service = common.serviceConfig cfg;
    };

    systemd.user.services.seqnix-failed = {
      Unit.Description = "Report that seqnix crashed";
      Service = {
        Type = "oneshot";
        ExecStart = "${common.failed}/bin/seqnix-failed";
      };
    };

    systemd.user.timers.seqnix = {
      Unit.Description = "Check installed packages against exploited vulnerabilities";
      Timer = common.timerConfig cfg;
      Install.WantedBy = [ "timers.target" ];
    };
  };
}
