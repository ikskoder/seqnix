# `nix flake check`: the Nix options judge the settings samples the way the
# tool and the settings page do. crates/seqnix/src/settings_samples.json holds
# whole settings files: "ok" ones must pass the options and the assertions of
# common.nix, every other one must be refused by them (a type that does not
# match, an unknown entry or a failed assertion). The tool reads the same
# samples in a unit test, the page in its self-test, so the three cannot drift
# apart without a red check.
{ pkgs }:

let
  inherit (pkgs) lib;
  common = import ./common.nix { inherit lib pkgs; };
  samples = builtins.fromJSON (builtins.readFile ../crates/seqnix/src/settings_samples.json);

  # The entries the tool reads; anything else it refuses, and so must this
  # check (a key such as `interval` or `keyFile` would otherwise reach a real
  # option under another spelling, or be dropped unseen).
  known = [
    "channels"
    "lock_file"
    "lock_inputs"
    "hints"
    "classifier"
    "cve_records"
    "tracker_reconcile_days"
    "nvd"
    "ignore"
    "update_delay_days"
    "epss_threshold_percent"
    "strict_privacy"
    "report_levels"
  ];
  knownClassifier = [
    "provider"
    "url"
    "model"
    "key_file"
    "threshold"
    "max_per_run"
  ];
  onlyKnown =
    s:
    builtins.all (k: builtins.elem k known) (builtins.attrNames s)
    && (
      !(s ? classifier)
      || !(builtins.isAttrs s.classifier)
      || builtins.all (k: builtins.elem k knownClassifier) (builtins.attrNames s.classifier)
    );

  # A settings file (the JSON the tool reads) as the module options.
  toOptions =
    s:
    lib.optionalAttrs (s ? channels) { inherit (s) channels; }
    // lib.optionalAttrs (s ? lock_file) { lockFile = s.lock_file; }
    // lib.optionalAttrs (s ? lock_inputs) { lockInputs = s.lock_inputs; }
    // lib.optionalAttrs (s ? hints) { inherit (s) hints; }
    // lib.optionalAttrs (s ? tracker_reconcile_days) { trackerReconcileDays = s.tracker_reconcile_days; }
    // lib.optionalAttrs (s ? cve_records) { cveRecords = s.cve_records; }
    // lib.optionalAttrs (s ? nvd) { inherit (s) nvd; }
    // lib.optionalAttrs (s ? ignore) { inherit (s) ignore; }
    // lib.optionalAttrs (s ? update_delay_days) { updateDelayDays = s.update_delay_days; }
    // lib.optionalAttrs (s ? epss_threshold_percent) { epssThresholdPercent = s.epss_threshold_percent; }
    // lib.optionalAttrs (s ? strict_privacy) { strictPrivacy = s.strict_privacy; }
    // lib.optionalAttrs (s ? report_levels) { reportLevels = s.report_levels; }
    // lib.optionalAttrs (s ? classifier) {
      # Not an attribute set: left for the module system to refuse.
      classifier =
        if builtins.isAttrs s.classifier then
          lib.mapAttrs' (
            k: v:
            lib.nameValuePair (
              {
                key_file = "keyFile";
                max_per_run = "maxPerRun";
              }
              .${k} or k
            ) v
          ) s.classifier
        else
          s.classifier;
    };

  accepted =
    s:
    let
      cfg =
        (lib.evalModules {
          modules = [
            { options.services.seqnix = common.options; }
            { services.seqnix = toOptions s; }
          ];
        }).config.services.seqnix;
      judged = builtins.tryEval (
        builtins.deepSeq cfg (builtins.all (a: a.assertion) (common.assertions cfg))
      );
    in
    onlyKnown s && judged.success && judged.value;

  wrong = builtins.filter (x: accepted x.settings != (x.expect == "ok")) samples;
in
# A wrong verdict is a failed check (exit 1 with the samples), not an
# evaluation that could not finish.
pkgs.runCommand "seqnix-settings-rules"
  {
    count = toString (builtins.length samples);
    wrongJSON = builtins.toJSON wrong;
    nWrong = toString (builtins.length wrong);
  }
  ''
    if [ "$count" -lt 30 ]; then
      echo "settings-rules: only $count samples were read" >&2
      exit 1
    fi
    if [ "$nWrong" != 0 ]; then
      echo "settings-rules: the Nix options judge these samples differently from the tool and the page:" >&2
      printf '%s\n' "$wrongJSON" >&2
      exit 1
    fi
    echo "$count settings samples judged as the tool and the page judge them" > $out
  ''
