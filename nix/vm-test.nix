# What the scenarios cannot show about the NixOS module: a real system
# service under its own user, real file modes, the user units of two users,
# the path unit, the nix daemon. Offline, on the scenarios' fixtures. A flake
# check only: nothing here is part of the package.
{ pkgs, self }:

let
  fixtures = pkgs.runCommand "seqnix-vm-fixtures" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    export HOME="$TMPDIR"
    python3 -I ${./vm-fixtures.py} ${../tests/test_scenarios.py} "$out"
  '';
  notify = pkgs.writeShellScript "seqnix-test-notify" ''
    printf '%s\n' "$*" >> "$HOME/notify.log"
  '';
  envFile = "${fixtures}/env";
in
pkgs.testers.runNixOSTest {
  name = "seqnix-system-service";
  nodes.machine = {
    imports = [ self.nixosModules.default ];
    services.seqnix = {
      enable = true;
      failureNotifications = "everyone";
      channels.stable = "nixos-26.05";
      # No NVD fixtures here: the name match is the scenarios' to test.
      nvd = false;
      # In a home the service cannot read: bound into its view.
      lockFile = "/home/alice/cfg/flake.lock";
      lockInputs.stable = "nixpkgs";
    };
    systemd.services.seqnix.serviceConfig.EnvironmentFile = envFile;
    systemd.user.services.seqnix-notify.serviceConfig.EnvironmentFile = envFile;
    systemd.user.services.seqnix-notify.environment.SEQNIX_NOTIFY_SEND = "${notify}";
    users.users.alice = {
      isNormalUser = true;
      linger = true;
    };
    users.users.bob.isNormalUser = true;
  };
  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("seqnix-notify.path", "alice")
    # alice's lock file, in a folder only she can enter.
    lock = '{"nodes": {"root": {"inputs": {"nixpkgs": "nixpkgs"}}, "nixpkgs": {"locked": {"rev": "0123456789abcdef0123456789abcdef01234567", "lastModified": 1700000000, "type": "github", "owner": "nixos", "repo": "nixpkgs"}, "original": {"ref": "nixos-26.05", "type": "github", "owner": "nixos", "repo": "nixpkgs"}}}, "root": "root", "version": 7}'
    machine.succeed(f"su - alice -c 'mkdir -m 700 cfg && cat > cfg/flake.lock' <<'EOF'\n{lock}\nEOF")
    machine.succeed("systemctl start seqnix.service")
    # The service read it through the bind, the home stays closed to it.
    machine.fail("grep -q 'lock file could not be read' /var/lib/seqnix/status.json")
    # The results are every user's to read, the rest and the lock are not.
    assert machine.succeed("stat -c %a /var/lib/seqnix").strip() == "755"
    assert machine.succeed("stat -c %a /var/lib/seqnix/status.json").strip() == "644"
    assert machine.succeed("stat -c %a /var/lib/seqnix/findings.json").strip() == "644"
    assert machine.succeed("stat -c %a /var/lib/seqnix/lock").strip() == "600"
    assert machine.succeed("stat -c %U /var/lib/seqnix/status.json").strip() == "seqnix"
    assert '"result":"success"' in machine.succeed("cat /var/lib/seqnix/service-result")
    machine.succeed("grep -q last_success /var/lib/seqnix/status.json")
    # Root cannot run the service's check over its files.
    out = machine.fail("SEQNIX_ROLE=service SEQNIX_STATE=/var/lib/seqnix seqnix check --quiet 2>&1")
    assert "owner of its state folder" in out, out
    # alice's user manager runs: the path unit told her.
    machine.wait_until_succeeds("grep -q 'seqnix:' /home/alice/notify.log", timeout=120)
    # bob without a session: his own deliver tells him once.
    bob = "set -a; . ${envFile}; set +a; SEQNIX_NOTIFY_SEND=${notify}"
    machine.succeed(f"su - bob -c '{bob} seqnix deliver'")
    machine.succeed("grep -q 'seqnix:' /home/bob/notify.log")
    machine.succeed(f"su - bob -c '{bob} seqnix deliver'")
    assert machine.succeed("grep -c 'For details run' /home/bob/notify.log").strip() == "1"
    # A user reads the service's results and runs no check of their own.
    assert "foo" in machine.succeed(f"su - bob -c '{bob} seqnix list'")
    out = machine.fail(f"su - bob -c '{bob} seqnix check --quiet' 2>&1")
    assert "system service" in out, out
  '';
}
