# NixOS module: one system service checks the machine, and each user's own
# units tell that user what it found. The check runs once, whatever the
# number of users (each one used to download the NVD and walk the tracker on
# their own), as the system user `seqnix`, which may write its state and
# cache and nothing else. Its results (`status.json`, `findings.json`) are
# readable by every user; everything else it keeps stays private.
#
# Users read the results with the usual commands (the package's wrapper
# points them at /var/lib/seqnix) and keep their own ignores, their record of
# what they were told and their pages in their own state folder. `seqnix
# deliver` tells them, started when the service has written its status and
# by a timer for reminders.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  inherit (lib) mkOption types;
  cfg = config.services.seqnix;
  common = import ./common.nix { inherit lib pkgs; };
  shared = "/var/lib/seqnix";

  # The service reads no home: the lock file is bound into its own view (the
  # same file, so its time still tells whether it changed after the switch)
  # and the classifier key is handed over as a credential.
  hasLock = cfg.lockFile != null && cfg.lockFile != "";
  hasKey = cfg.classifier.keyFile != "";
  lockInside = "/run/seqnix/flake.lock";
  keyInside = "/run/credentials/seqnix.service/classifier-key";
  serviceConfigFile = common.configFileWith cfg (
    lib.optionalAttrs hasLock { lock_file = lockInside; }
    // lib.optionalAttrs hasKey { classifier.key_file = keyInside; }
  );
  base = if cfg.package != null then cfg.package else pkgs.callPackage ./package.nix { };
  servicePackage = base.override {
    configFile = serviceConfigFile;
    withClipboard = false;
  };
  userPackage = base.override {
    configFile = common.configFile cfg;
    withClipboard = cfg.clipboard;
    sharedState = shared;
  };

  # After every run, success or not: the users' `seqnix deliver` tells of a
  # failed one (a system service reaches no desktop, and its journal is not
  # every user's to read).
  result = pkgs.writeShellScript "seqnix-service-result" ''
    tmp="$STATE_DIRECTORY/service-result.tmp"
    printf '{"result":"%s","status":"%s","at":"%s"}\n' \
      "''${SERVICE_RESULT:-unknown}" "''${EXIT_STATUS:-}" "$(${pkgs.coreutils}/bin/date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp"
    ${pkgs.coreutils}/bin/chmod 0644 "$tmp"
    ${pkgs.coreutils}/bin/mv -f "$tmp" "$STATE_DIRECTORY/service-result"
  '';
in
{
  options.services.seqnix = common.options // {
    failureNotifications = mkOption {
      type = types.enum [
        "everyone"
        "wheel"
      ];
      # No default on purpose: the machine's owner decides.
      description = ''
        Who is told that the check of this machine failed or has not been
        complete for days: every user, or only the members of `wheel` (the
        ones who can do something about it). Required.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = common.assertions cfg ++ [
      {
        assertion = !hasLock || lib.hasPrefix "/" cfg.lockFile;
        message = "services.seqnix.lockFile must be an absolute path with the NixOS module: the check runs as a system service, not in your home.";
      }
      {
        # They go into the unit file as they are: no space, colon or percent.
        assertion = lib.all (p: p == "" || builtins.match "[A-Za-z0-9._/+@-]+" p != null) [
          (if hasLock then cfg.lockFile else "")
          cfg.classifier.keyFile
        ];
        message = "services.seqnix.lockFile and classifier.keyFile may hold only letters, digits and . _ / + @ - with the NixOS module (they go into the unit file).";
      }
      {
        assertion = !hasKey || lib.hasPrefix "/" cfg.classifier.keyFile;
        message = "services.seqnix.classifier.keyFile must be an absolute path with the NixOS module: the check runs as a system service, not in your home.";
      }
      {
        # The check asks the nix daemon which programs use a finding.
        assertion = lib.any (u: lib.elem u config.nix.settings.allowed-users) [
          "*"
          "seqnix"
          "@seqnix"
        ];
        message = "seqnix: add \"seqnix\" to nix.settings.allowed-users, the system service asks the nix daemon which programs use a finding.";
      }
    ];
    warnings = lib.optional (lib.any (u: u.services.seqnix.enable or false) (
      lib.attrValues (config.home-manager.users or { })
    )) "seqnix is on in the NixOS module and in home-manager: every such user gets two checks and two notifications. Use one of them.";

    environment.systemPackages = [ userPackage ];

    users.users.seqnix = {
      isSystemUser = true;
      group = "seqnix";
      home = "/var/cache/seqnix";
      description = "seqnix vulnerability check";
    };
    users.groups.seqnix = { };

    systemd.services.seqnix = {
      description = "Check installed packages against exploited vulnerabilities";
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      environment = {
        SEQNIX_ROLE = "service";
        HOME = "/var/cache/seqnix";
      };
      serviceConfig = common.serviceConfig cfg // {
        ExecStart = "${servicePackage}/bin/seqnix check --only-if-due --quiet";
        ExecStopPost = "${result}";
        User = "seqnix";
        Group = "seqnix";
        # Every user reads the results; the files the tool shares are made
        # readable by itself, everything else stays 0600.
        StateDirectoryMode = "0755";
        ProtectHome = if hasLock then "tmpfs" else true;
        # "-": a lock file that is not there is the tool's "could not look".
        BindReadOnlyPaths = lib.optional hasLock "-${cfg.lockFile}:${lockInside}";
        LoadCredential = lib.optional hasKey "classifier-key:${cfg.classifier.keyFile}";
      };
    };

    systemd.timers.seqnix = {
      description = "Check installed packages against exploited vulnerabilities";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "10m";
        OnUnitActiveSec = cfg.interval;
        RandomizedDelaySec = "5m";
      };
    };

    # Each user: told when the service has written its status, and on a
    # timer for reminders and for the warning that the check is not working.
    systemd.user.services.seqnix-notify = {
      description = "Tell this user what the seqnix check found";
      unitConfig.ConditionUser = "!@system";
      environment.SEQNIX_FAILURES_TO = cfg.failureNotifications;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${userPackage}/bin/seqnix deliver";
        Nice = 10;
        NoNewPrivileges = true;
        RestrictAddressFamilies = "AF_UNIX";
      };
    };

    systemd.user.paths.seqnix-notify = {
      description = "Tell this user what the seqnix check found";
      wantedBy = [ "default.target" ];
      unitConfig.ConditionUser = "!@system";
      # The status is written last by a check, the result after every run
      # (a run that crashed may write no status).
      pathConfig.PathChanged = [
        "${shared}/status.json"
        "${shared}/service-result"
      ];
    };

    systemd.user.timers.seqnix-notify = {
      description = "Tell this user what the seqnix check found";
      wantedBy = [ "timers.target" ];
      unitConfig.ConditionUser = "!@system";
      timerConfig = {
        OnStartupSec = "1min";
        OnUnitActiveSec = cfg.interval;
      };
    };
  };
}
