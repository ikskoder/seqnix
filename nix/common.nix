# Shared by the home-manager and the NixOS module: options, the configured
# package and the unit settings. The two modules differ only in how a user
# unit is spelled.
{ lib, pkgs }:

let
  inherit (lib) mkOption mkEnableOption types;
in
rec {
  options = {
    enable = mkEnableOption "seqnix, a vulnerability watch that only reports real threats to this machine";

    channels = mkOption {
      type = types.attrsOf (types.strMatching "[a-z0-9.-]{3,40}");
      default = { };
      example = {
        stable = "nixos-26.05";
        unstable = "nixos-unstable";
      };
      description = ''
        Channels whose package index is used to resolve package names and to
        tell whether a fresh release already ships a fixed version. Label to
        channel name. Empty: the channel the running system was built from,
        guessed from its version string. A system built from a flake on
        unstable cannot be told from a release that way, so set this.

        These options are written to a file in the store and the command reads
        that file. A `~/.config/seqnix/config.json` is not looked at then,
        unless `SEQNIX_CONFIG` points at it.
      '';
    };

    lockFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "~/nixos-config/flake.lock";
      description = ''
        Optional flake.lock, read for the age of each nixpkgs pin and the pin
        advice. With the NixOS module an absolute path (the system service
        reads no home, it is handed this one file).
      '';
    };

    lockInputs = mkOption {
      type = types.attrsOf (types.strMatching "[A-Za-z0-9_.-]{1,60}");
      default = { };
      example = {
        stable = "nixpkgs";
        unstable = "nixpkgs-unstable";
      };
      description = "Which flake input each label is, for `lockFile`.";
    };

    trackerReconcileDays = mkOption {
      type = types.ints.between 1 365;
      default = 30;
      example = 7;
      description = ''
        Days between full reads of the tracker window to catch deletions
        and missed edits. Other checks ask only for new and changed issues.
      '';
    };

    cveRecords = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Read the CVE record itself when the nixpkgs tracker gives no range of
        affected versions. The records asked for come from the tracker's list,
        never from what is installed: about 300 small requests to the CVE
        Program (cveawg.mitre.org) the first time, then a few dozen a day.
        Off: such findings stay "version not confirmed".
      '';
    };

    nvd = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Compare the installed packages with the NVD vulnerability database on
        this machine. It finds exploited vulnerabilities the nixpkgs tracker
        never tied to a package, and its version ranges settle many versions
        the other sources leave unclear. Leave it on: without it seqnix misses
        exactly the threats it is for. It costs the whole database once (about
        250 MB), the changes every three days (about 7 MB) and the whole
        database again every 90 days. Off removes the copy.
      '';
    };

    strictPrivacy = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Hide from the release server of NixOS what the timing of the requests
        could still tell: whether a critical or high finding is open (the
        release of the update wait then moves on sooner) and which nixpkgs
        revision the lock file pins. On, the release of the update wait moves
        on every day (a package list of about 10 MB for almost every new
        channel release, some 150 to 300 MB a month), and the pin advice
        covers only pins on a release seqnix holds anyway. It does not hide
        what the binary cache, the DNS server or the network see.
      '';
    };

    reportLevels = mkOption {
      type = types.listOf (types.enum [ "critical" "high" "medium" "low" ]);
      default = [ "critical" "high" "medium" ];
      example = [ "critical" "high" ];
      description = ''
        The levels the HTML report shows when it opens. The other levels are
        still counted at the top of the report, and a click on one shows its
        findings. It changes nothing else: what is found and what notifies
        stay the same.
      '';
    };

    epssThresholdPercent = mkOption {
      type = types.numbers.between 0.1 50;
      default = 10;
      example = 4;
      description = ''
        The EPSS score in per cent (the estimated chance of attacks in the next
        30 days) from which a finding whose installed version is affected is
        high, which means a notification. 10: quiet, only clearly likely
        attacks. 4: what the FIRST EPSS team gives as the same amount of work
        as acting on every CVSS critical vulnerability (about the top tenth).
        0.8: their equivalent of acting on CVSS high and critical (about the
        top half), too many to be told of on a desktop. FIRST says the choice
        is each user's own: https://www.first.org/epss/using-epss
      '';
    };
    updateDelayDays = mkOption {
      type = types.nullOr (types.ints.between 1 365);
      default = null;
      example = 3;
      description = ''
        The days you wait before updating to a channel release (a guard
        against a poisoned release). The report then shows, for each channel,
        the newest release published at least this many days ago next to the
        newest one. It only shows: it never changes a finding or the advice.
        One small request a day per channel to the release list behind
        releases.nixos.org, and the package list of that older release when
        it changes. null: off.
      '';
    };

    # A submodule, not attrsOf: a misspelt key must fail the build, not be
    # written to the file and refused when the timer first runs.
    hints = mkOption {
      type = types.submodule {
        options = lib.genAttrs [ "update" "kernel" "urgent" ] (
          _:
          mkOption {
            # One line, no control characters: it is shown as one line of a
            # finding (singleLineStr would let a trailing newline through).
            type = types.strMatching "[^[:cntrl:]]*";
            default = "";
          }
        );
      };
      default = { };
      example = {
        update = "nix flake update && nixos-rebuild switch";
      };
      description = ''
        What to tell the user to do, in this machine's own commands:
        `update` (an update fixes it), `kernel` (the kernel needs a newer
        version), `urgent` (extra line when something critical is open).
        Empty: the built-in general wording.
      '';
    };

    classifier = {
      provider = mkOption {
        type = types.enum [
          ""
          "jev"
          "gemini"
          "microsoft"
          "cloudflare"
          "local"
        ];
        default = "";
        description = ''
          Optional. A decision model that judges whether the wording of a
          record says the release itself was compromised (a backdoor, a
          trojanised release), instead of the built-in pattern. Empty: off,
          nothing is sent anywhere, and a match of the built-in pattern
          is "not confirmed" (high), never critical.

          `jev`: TypeSafe AI. `gemini`: Google's Gemini Decisions API.
          `microsoft`: Microsoft-Decision-1 in your Foundry resource (needs
          `url` and `model`, the deployment name). `cloudflare`: Clef on
          Workers AI (needs `url` with your account). `local`: a server on
          this machine that answers the same request, for open weights such
          as Clef-flash (needs `url`, and `keyFile` only if the server asks
          for a key, sent as `Authorization: Bearer`): nothing leaves the
          machine.

          With a hosted provider the texts of public tracker records that
          contain words such as "malicious" or "backdoor" are sent to that
          company under your key. Which texts are sent never depends on what
          is installed here.
        '';
      };
      url = mkOption {
        type = types.strMatching "(https?://[^ ?#]{3,300})?";
        default = "";
        example = "http://127.0.0.1:8080/v1/systemone";
        description = "Address of the endpoint, for `microsoft`, `cloudflare` and `local` only.";
      };
      model = mkOption {
        type = types.strMatching "[A-Za-z0-9._-]{0,60}";
        default = "";
        description = "Model name. Empty: the provider's default.";
      };
      keyFile = mkOption {
        # A string, not a path: a path literal would copy the key into the store.
        type = types.strMatching "((/|~/)[^\n]*)?";
        default = "";
        example = "~/.config/seqnix/classifier.key";
        description = ''
          File that holds the API key, mode 600, readable by the user the
          check runs as. Optional for `local`. With the NixOS module an
          absolute path, in a folder only administrators can write: systemd
          reads it as root and hands it to the system service.
        '';
      };
      threshold = mkOption {
        type = types.numbers.between 0.5 0.99;
        default = 0.9;
        description = "How sure the model must be before a record counts as a compromised release.";
      };
      maxPerRun = mkOption {
        type = types.ints.between 1 2000;
        default = 200;
        description = ''
          The most texts the model is asked about in one check: a limit on
          cost and on the provider's rate limits. Texts left over wait for
          the next check.
        '';
      };
    };

    ignore = mkOption {
      type = types.listOf (
        types.submodule {
          options = {
            key = mkOption {
              type = types.strMatching "[TVKLI]:[[:graph:]]{1,198}";
              description = "The key of the finding, as `seqnix show` prints it (not its SQ- number).";
            };
            level = mkOption {
              type = types.enum [
                "critical"
                "high"
                "medium"
                "low"
              ];
              description = "The level it was accepted at: it holds until the finding's level rises above it.";
            };
            reason = mkOption {
              type = types.strMatching ".*[^[:space:]].*";
              description = "Why it was accepted, at most 200 bytes (fewer letters outside plain English).";
            };
          };
        }
      );
      default = [ ];
      example = [
        {
          key = "T:NIXPKGS-2026-0001:foo";
          level = "high";
          reason = "the program is never started here";
        }
      ];
      description = ''
        Findings accepted for every user of this machine, hidden until their
        level rises. Each user can still hide others with `seqnix ignore`.
      '';
    };

    package = mkOption {
      type = types.nullOr types.package;
      default = null;
      example = lib.literalExpression "inputs.seqnix.packages.\${pkgs.stdenv.hostPlatform.system}.default";
      description = ''
        The seqnix package to run, for example the flake's own build with its
        pinned nixpkgs. Null: built with this system's nixpkgs. The settings
        are added to it either way.
      '';
    };

    clipboard = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Install wl-copy (wl-clipboard) with seqnix, for `seqnix export --copy`.
        Off: that command uses a wl-copy already on PATH, or prints the text.
      '';
    };

    interval = mkOption {
      type = types.str;
      default = "3h";
      description = ''
        How often the timer ticks. The check itself runs about once a day; the
        tick is what retries a failed fetch and delivers a notification that
        was found before the desktop was up.
      '';
    };
  };

  # The same rule as `is_label` and the reserved label in crates/seqnix/src/config.rs.
  assertions =
    cfg:
    map (label: {
      assertion = builtins.match "[a-z][a-z0-9-]{0,20}" label != null && label != "schema";
      message =
        if label == "schema" then
          "services.seqnix: the label \"schema\" is taken by seqnix itself, choose another one."
        else
          "services.seqnix: the label \"${label}\" must be lowercase letters, digits and dashes, and start with a letter.";
    }) (builtins.attrNames cfg.channels ++ builtins.attrNames cfg.lockInputs)
    ++ [
      {
        assertion = builtins.elem cfg.classifier.provider [ "" "local" ] || cfg.classifier.keyFile != "";
        message = "services.seqnix.classifier: every provider except local needs keyFile, the path of a file that holds the API key (for local it is optional).";
      }
      {
        # The same patterns as `url_ok` in crates/seqnix/src/config.rs, so a wrong address fails the build, not the first timer run.
        assertion =
          let
            p = cfg.classifier.provider;
            u = cfg.classifier.url;
            pattern = {
              microsoft = "https://[a-z0-9.-]{3,120}/[A-Za-z0-9._/-]{1,200}";
              cloudflare = "https://api[.]cloudflare[.]com/client/v4/accounts/[0-9a-f]{32}/ai/run/@cf/[A-Za-z0-9._/-]{1,80}";
              local = "http://(127[.]0[.]0[.]1|localhost|\\[::1])(:[0-9]{1,5})/[A-Za-z0-9._/-]{0,100}";
            };
          in
          let
            m = if pattern ? ${p} then builtins.match pattern.${p} u else null;
            # The port of a local address is 1 to 65535, as `url_ok` has it
            # (leading zeros allowed there too).
            portOk =
              p != "local"
              || (
                let
                  n = lib.toIntBase10 (lib.removePrefix ":" (builtins.elemAt m 1));
                in
                n >= 1 && n <= 65535
              );
          in
          if pattern ? ${p} then
            m != null && portOk && !(lib.hasInfix ".." u) && !(lib.hasInfix "//" (lib.removePrefix "https://" (lib.removePrefix "http://" u)))
          else
            u == "";
        message = "services.seqnix.classifier.url: microsoft, cloudflare and local need the address of their endpoint (https, or http to this machine for local), the other providers take none.";
      }
      {
        assertion = cfg.classifier.provider != "microsoft" || cfg.classifier.model != "";
        message = "services.seqnix.classifier.model: microsoft needs the name of your deployment.";
      }
      {
        assertion = !(lib.hasPrefix builtins.storeDir cfg.classifier.keyFile);
        message = "services.seqnix.classifier.keyFile points into the Nix store, where every user can read it.";
      }
      {
        assertion = !(lib.hasSuffix "/" cfg.classifier.keyFile);
        message = "services.seqnix.classifier.keyFile is the path of a file, not of a folder.";
      }
      {
        assertion = builtins.all (i: builtins.stringLength i.reason <= 200) cfg.ignore;
        message = "services.seqnix.ignore: a reason has at most 200 bytes (fewer letters outside plain English).";
      }
      {
        assertion =
          let
            keys = map (i: i.key) cfg.ignore;
          in
          builtins.length keys == builtins.length (lib.unique keys);
        message = "services.seqnix.ignore: a finding is listed twice.";
      }
      {
        # Without the file the inputs name nothing, and every run would fail to read the pins.
        assertion = cfg.lockInputs == { } || (cfg.lockFile != null && cfg.lockFile != "");
        message = "services.seqnix.lockInputs needs lockFile, the flake.lock they are read from.";
      }
      {
        assertion = cfg.reportLevels != [ ];
        message = "services.seqnix.reportLevels: name at least one level the report shows when it opens.";
      }
    ];

  configFile = cfg: configFileWith cfg { };

  # The settings file, with `extra` laid over it (the NixOS module points the
  # system service at the lock file and key it is handed).
  configFileWith =
    cfg: extra:
    pkgs.writeText "seqnix-config.json" (
      builtins.toJSON (
        lib.recursiveUpdate (
        {
          inherit (cfg) channels hints nvd ignore;
          lock_file = if cfg.lockFile == null then "" else cfg.lockFile;
          lock_inputs = cfg.lockInputs;
          cve_records = cfg.cveRecords;
          tracker_reconcile_days = cfg.trackerReconcileDays;
          classifier = {
            inherit (cfg.classifier) provider model url threshold;
            key_file = cfg.classifier.keyFile;
            max_per_run = cfg.classifier.maxPerRun;
          };
        }
        # Written only when set: the tool reads a missing entry as off.
        // lib.optionalAttrs (cfg.epssThresholdPercent != 10) {
          epss_threshold_percent = cfg.epssThresholdPercent;
        }
        // lib.optionalAttrs (cfg.updateDelayDays != null) {
          update_delay_days = cfg.updateDelayDays;
        }
        // lib.optionalAttrs cfg.strictPrivacy {
          strict_privacy = true;
        }
        // lib.optionalAttrs (cfg.reportLevels != [ "critical" "high" "medium" ]) {
          report_levels = cfg.reportLevels;
        }
        ) extra
      )
    );

  package =
    cfg:
    (if cfg.package != null then cfg.package else pkgs.callPackage ./package.nix { }).override {
      configFile = configFile cfg;
      withClipboard = cfg.clipboard;
    };

  # Fires only when the tool itself crashes. Expected failures (no network,
  # a feed that changed shape) are handled inside and exit 0.
  failed = pkgs.writeShellApplication {
    name = "seqnix-failed";
    runtimeInputs = [ pkgs.libnotify ];
    text = ''
      notify-send -a seqnix -u critical "seqnix crashed" \
        "the vulnerability check is not working (journalctl --user -u seqnix)"
    '';
  };

  # The process parses attacker-influenced data from the network every day
  # under the user's own account. It may write its state and cache and nothing
  # else. The tool runs its daily check under exactly these settings.
  serviceConfig = cfg: {
    Type = "oneshot";
    ExecStart = "${package cfg}/bin/seqnix check --only-if-due --quiet";
    TimeoutStartSec = "45min";
    Nice = 19;
    IOSchedulingClass = "idle";

    # A bound on what a check that runs away (a bug, a feed made to blow up
    # the parser) can take from the desktop. Measured: the program itself
    # peaked at 160 MB on a real desktop (a check right after an update,
    # every index downloaded again) and at 200 MB on the synthetic day of
    # the NVD scan; the unit, with curl, gzip, brotli, nix-store and the
    # page cache of what it reads and writes, at 430 to 750 MB with older
    # builds that kept every index in one file. Above MemoryHigh the kernel
    # takes back page cache first and slows the check; MemoryMax ends it,
    # and the next timer tick tries again. mkDefault: an admin with a larger
    # system can raise both.
    MemoryHigh = lib.mkDefault "1G";
    MemoryMax = lib.mkDefault "2G";

    StateDirectory = "seqnix";
    StateDirectoryMode = "0700";
    CacheDirectory = "seqnix";
    CacheDirectoryMode = "0700";
    UMask = "0077";

    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = "read-only";
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectKernelTunables = true;
    ProtectControlGroups = true;
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    # AF_NETLINK: getaddrinfo uses it to learn whether IPv6 is usable.
    # AF_UNIX: the nix daemon socket and the session bus for the notification.
    RestrictAddressFamilies = "AF_INET AF_INET6 AF_UNIX AF_NETLINK";
    SystemCallArchitectures = "native";
    SystemCallFilter = [ "@system-service" ];
    CapabilityBoundingSet = "";
  };

  # A daily calendar timer was measured to fire at boot before the network and
  # the desktop exist, and a user manager has no network-online.target to wait
  # for. A tick plus "is it due" inside the tool retries instead.
  timerConfig = cfg: {
    OnStartupSec = "10m";
    OnUnitActiveSec = cfg.interval;
    RandomizedDelaySec = "5m";
  };
}
