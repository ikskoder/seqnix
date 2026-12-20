<h1 align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="crates/seqnix/src/seqnix-mark-dark.svg"><img src="crates/seqnix/src/seqnix-mark-light.svg" alt="" width="64" align="absmiddle"></picture> Seqnix</h1>

<p align="center">A vulnerability scanner for NixOS that stays quiet until something actually needs your attention.</p>

Run an ordinary vulnerability scanner on a NixOS desktop and you get hundreds of matches of the kind "this package name is in a vulnerability database". Taken seriously, they say you have to update around the clock or the machine is lost. Almost none of them needs action, so after a week nobody opens the report.

Seqnix starts from the same public advisories and notifies you about a handful. It speaks up only when an affected version is installed on your machine and the bug is already being exploited in the wild (the CISA KEV catalogue), is likely to be exploited within 30 days (a high EPSS score), or the release itself was compromised (a backdoor shipped inside the package). For each finding it shows which programs use the affected version and whether updating your channel actually fixes it. Critical and high findings arrive as desktop notifications, while medium and low ones wait quietly in the report and the history.

**What it needs and what it sees.** NixOS with flakes turned on (tested on 26.05), on `x86_64-linux` or `aarch64-linux`. It checks the packages of your NixOS system (the running, the booted and the next generation) and the running kernel, not user profiles, containers, Flatpak, AppImage or project dependencies such as Cargo and npm. It is free, needs no account or API key, and your package list never leaves the machine. Early alpha, written by an AI agent: see [Status](#status-an-early-alpha-written-by-an-ai-agent).

See what it reports before installing anything in the [demo report](https://ikskoder.github.io/seqnix/demo.html) (a made-up desktop built from real nixpkgs security tracker issues, real exploited CVEs and the versions those releases held), or generate a config or a one-off try command in your browser on the [settings page](https://ikskoder.github.io/seqnix/).

```mermaid
block-beta
    columns 4

    feeds("Public advisories<br/>and channel data"):2
    system("Packages in your current, booted and next system<br/>and the running kernel"):2

    space:4
    space check("Check installed versions locally<br/>and assess each finding"):2 space

    space:4
    space report("Findings in your report and history<br/>Which programs use the affected version?<br/>Does your channel have a fix?"):2 space

    space:4
    space alert("Desktop notification for new or escalated<br/>high and critical findings"):2 space

    feeds --> check
    system --> check
    check --> report
    report --> alert
```

**Contents**

- [Status: an early alpha, written by an AI agent](#status-an-early-alpha-written-by-an-ai-agent)
- [What it checks on your machine](#what-it-checks-on-your-machine)
- [What it looks at](#what-it-looks-at)
- [Commands](#commands)
- [Installation](#installation)
- [Optional: a model that judges the wording](#optional-a-model-that-judges-the-wording)
- [CVE records: when the tracker gives no versions](#cve-records-when-the-tracker-gives-no-versions)
- [An update lag: what the release N days old holds](#an-update-lag-what-the-release-n-days-old-holds)
- [Which pin to move](#which-pin-to-move)
- [Strict privacy](#strict-privacy)
- [What it does not see](#what-it-does-not-see)
- [Other tools](#other-tools)
- [Why it uses no third-party Rust crates](#why-it-uses-no-third-party-rust-crates)
- [Development](#development)
- [License](#license)

## Status: an early alpha, written by an AI agent

If you came across Seqnix by chance: it is an early alpha, not a finished and polished tool. It runs every day on its author's own machine and does what it was made for there, but nobody else has reviewed it yet and it has had one user. Do not rely on it alone for a machine that matters.

All of its code was written by an AI coding agent. A person designed the rules (what counts as evidence, what may close a finding, what may notify) and checks the parts they can judge, but not every line has been read by a person. What is meant to make up for that:

- No third-party Rust crates (see [below](#why-it-uses-no-third-party-rust-crates)), no `unsafe`, and lints that refuse the operations that can panic: a crafted feed can lead to a wrong answer or a failed source, not to a crash or to code execution.
- Offline end-to-end scenarios on generated fixtures. Each rule that once went wrong has one, and it was seen to fail when that rule was broken on purpose.
- A NixOS VM test of the system service, and a flake check that evaluates every Nix block of this README with the modules.

Reviews and any "this is wrong because..." are welcome in the issues.

While it is an alpha, nothing is promised to stay compatible between releases: settings, the files it keeps and its output may change without a migration. Whether there are further public releases depends on whether anyone else needs it.

## What it checks on your machine

Seqnix reads the Nix store closures of the active system (`/run/current-system`), the booted system (`/run/booted-system`), and the latest built system generation (`/nix/var/nix/profiles/system`). An older version can still matter after a switch, and a fix in the next boot may still need a reboot. The kernel check uses the running kernel version and the kernels of these generations. Packages installed only in a separate user profile are outside this inventory.

- **Critical** includes a CISA KEV entry with an affected version, or a record that Seqnix reads as describing a compromised release with an affected version. It needs no KEV entry, but it needs a confident answer of the optional model: without one a hit of the built-in phrase pattern is high, "not confirmed" (see [Optional: a model that judges the wording](#optional-a-model-that-judges-the-wording)). For kernel KEV entries with version ranges, this level requires an affected kernel in the active or booted system.
- **High** includes an affected version with an EPSS score of at least 10% by default (configurable with `services.seqnix.epssThresholdPercent`, or `epss_threshold_percent` in JSON, from 0.1 to 50), or an affected version of certain internet-facing packages with a network attack vector and CVSS 9.0 or higher. It also includes cases that warrant a manual check, such as a KEV entry whose affected version could not be confirmed.
- **Medium and low** include other tracker matches and installed versions that nixpkgs marks insecure. The report includes the reason for the level and the evidence for the version verdict.

Notifications are sent for new or escalated open critical and high findings. A new KEV entry in an existing finding also triggers a notification, even when the level stays the same. Open critical findings get a reminder after seven days.

If more than three days pass without a full check, Seqnix also warns that the data is stale. The status and the HTML report show failures by source. A source that only the settings can fix, such as a channel name that does not exist or a key file that cannot be read, is a warning at the top until it is fixed. Without the channel index no check is full. When a fetch fails, Seqnix can use a valid cached copy. A failed fetch or an unreadable cache alone is insufficient evidence to close a finding. If KEV or EPSS is unavailable, Seqnix still runs checks that have the data they need and marks the run incomplete.

## What it looks at

```mermaid
flowchart LR
    tracker["nixpkgs security tracker"]
    cve["CVE Program records<br/>(can be disabled)"]
    nvd["NVD feeds<br/>(can be disabled)"]
    kev["CISA KEV"]
    kernel["kernel.org"]
    epss["EPSS"]
    channels["Configured channels,<br/>update wait and pins"]
    index["Release package index<br/>(packages.json)"]

    tracker -->|"Package and version constraints"| affected["Is the installed<br/>version affected?"]
    tracker -->|"Tracker has no version range"| cve
    cve -->|"Upstream version ranges"| affected
    nvd -->|"Fallback product and version matches"| affected

    kev -->|"Linux kernel CVEs"| kernel
    kernel -->|"Fixed version for each branch"| affected

    kev -->|"Observed exploitation"| risk["How urgent is<br/>this finding?"]
    epss -->|"Chance of exploitation in 30 days"| risk
    tracker -->|"CVSS score, and wording that says<br/>the release was compromised"| risk

    channels -->|"Select releases"| index
    index -->|"Package names and insecure versions"| affected
    index -->|"Versions available to install"| fix["Does a channel update<br/>include a fix?"]
```

- The nixpkgs security tracker supplies reviewed mappings from CVEs to packages and the version constraints for those CVEs. After the initial read, Seqnix asks for new and changed issues, usually in one request. Each check reads at most ten pages of 100 issues and resumes unfinished work on the next check. Every 30 days it reads the full window (90 days by default) to catch deletions and missed edits. Set `services.seqnix.trackerReconcileDays` (`tracker_reconcile_days` in JSON) to change this interval, from 1 to 365 days.
- CISA KEV: what is actually being exploited. Downloaded again only when it changed (about 2 MB).
- EPSS estimates the probability of exploitation within the next 30 days, published once a day (about 3 MB, downloaded once per new file). [FIRST's explanation](https://www.first.org/epss/how-it-works)
- kernel.org records: the version of each kernel branch in which a vulnerability is fixed, for the kernel entries of KEV. Every record is read again daily, whatever kernel runs here (about 40 records, 450 KB). The kernel is checked by its own rule.
- Each channel's package index (`packages.json`) maps tracker package attributes to Nix store names, lists the versions in the latest release, and carries nixpkgs' insecure marks. Seqnix asks the channel for its latest release once a day (a request without a body) and downloads the index only when a new release appeared (9 to 11 MB compressed, and a channel often has a new release every day or two). Each release is kept once, whatever uses it: the latest release, the release of the update lag and a pin share one copy.
- CVE records from the CVE Program, for the tracker records that give no range of affected versions (see below).
- The NVD vulnerability database is a fallback for older advisories. The name-match scan runs every three days and can raise a high finding only when KEV corroborates the CVE and product match. Seqnix downloads the yearly feeds in full (about 250 MB on the first run), fetches the changes between full refreshes, and refreshes the full copy every 90 days or if the changes feed no longer covers the gap. It resumes an interrupted full download. For a CVE already tied to a package by the tracker or an exact KEV product alias, an NVD range can turn an unknown version verdict into "affected". This requires a matching package name, an upper bound, an installed release number, and a range that applies to this machine: an NVD configuration can name the systems a product is vulnerable on, and only a range with no such condition, or with plain Linux among its systems, raises a verdict. A range for other systems only (Windows, macOS, Android) is no name match either, and one with a condition Seqnix cannot judge (a distribution such as Alpine Linux, a kernel version, hardware, another program) stays a lead to check. Versions outside the ranges stay unknown, and the card can show the NVD ranges for manual comparison, with "on other systems only" or "under conditions" where that applies. `services.seqnix.nvd = false;` (`nvd` in JSON) switches all of this off and removes the copy, but Seqnix then misses exploited vulnerabilities the tracker never tied to a package and leaves more versions unclear: leave it on unless the downloads are a real problem.

The version verdict is affected, not affected, or unknown. A GitHub issue's open or closed status is shown as context. Update advice comes from comparing the versions published for your channels.

Matching happens locally. The list of installed packages is never sent anywhere: every request fetches public data, and what is fetched is chosen without looking at what is installed. The CVE records asked for are chosen from the tracker list, the kernel records from KEV, the release data by your channels and optional pins. The optional hosted wording classifier receives selected public tracker texts, chosen the same way. Two things can still show in the requests to the release server of NixOS. While a critical or high finding is open, the release of the update lag is the exact one, which can cost a download the lag would otherwise skip. With pins in the settings, Seqnix downloads the package index of each pinned release, which names the nixpkgs revision your lock file pins. [Strict privacy](#strict-privacy) hides both.

The servers Seqnix asks: `tracker.security.nixos.org` (the tracker), `channels.nixos.org` and `releases.nixos.org` (the channels' releases and package indexes), `nix-releases.s3.amazonaws.com` (the list of releases, for the update lag and pins), `www.cisa.gov` (KEV), `epss.empiricalsecurity.com` (EPSS), `git.kernel.org` (kernel records), `cveawg.mitre.org` (CVE records) and `nvd.nist.gov` (NVD), plus the provider of a hosted wording classifier when one is set. A link in the report or a card is opened only when you follow it.

## Commands

```bash
seqnix                                # same as status: last full check, sources, open critical and high findings
seqnix brief                          # short summary of saved results for an update script
seqnix list                           # open findings at medium or above
seqnix list --all                     # the whole history, closed and ignored included
seqnix show SQ-0048                   # one finding, which programs use it, and what to do
seqnix html --open                    # open the standalone HTML report in the default browser
seqnix export                         # text of the open critical and high findings
seqnix export SQ-0048 --copy          # copy one finding to the Wayland clipboard
seqnix ignore SQ-0048 --reason "why"  # hide a finding until its level rises
seqnix ignore SQ-0048 --undo          # remove the ignore
seqnix check                          # check now
seqnix settings --open                # validate settings and generate Nix or JSON to copy
```

`list` and `export` accept `--min-level`, `--state`, and `--since`. Exports omit titles from external feeds by default. Use `--with-text` to include them. Use `seqnix check --no-notify` to print the notification text in the terminal. Use `seqnix check --name-match now` to run the NVD scan immediately. With the NixOS module `check` is the system service's, and `seqnix deliver` (run by each user's own units) tells that user what it found. See `seqnix --help` and each command's `--help` for the full set of options.

`brief` is intended for human-readable output in update scripts. It returns success even when the saved results are stale or missing. Check the date of the last full check and the source rows in `status` to see how current the findings are.

The HTML report works offline. It groups findings by what to do and has a **By program** view showing the findings that reach each program. Use `seqnix html` or `seqnix settings` to generate the file and print its path. The `--open` flag uses `xdg-open`.

The report opens with critical, high and medium findings shown. To open it with only critical and high, set `services.seqnix.reportLevels = [ "critical" "high" ];` (`report_levels` in JSON, one or more of `critical`, `high`, `medium` and `low`). The other levels are still counted at the top of the report, and a click on a level shows its findings. Nothing else changes: findings, notifications, `list` and `export` stay the same. With the NixOS module the setting is the same for every user. A changed setting shows in the report after the next check or `seqnix html`.

## Installation

What it needs:

- NixOS, tested on 26.05, on `x86_64-linux` or `aarch64-linux`.
- Flakes: the `nix-command` and `flakes` features turned on. A configuration without flakes is not supported.
- For notifications, a desktop notification service. GNOME and KDE have one. On sway, Hyprland and other window managers, run one such as mako or dunst, or notifications do not appear.

You can prepare the settings before installing, on the [settings page](https://ikskoder.github.io/seqnix/). It runs in your browser: your `flake.lock` is read there to list its nixpkgs inputs, and nothing you choose is sent anywhere. It gives the `services.seqnix` block to paste. Its tab "Try it first" gives instead a command that checks this computer once with those settings, straight from GitHub, without installing anything, and the command that removes what the try left. That command reads the nixpkgs security tracker only 10 days back instead of 90: volunteers run the tracker, and many people trying Seqnix at the same time must not overload it.

For a one-off scan without installing anything, run `nix run github:ikskoder/seqnix -- check` (with flakes turned off: `nix --extra-experimental-features "nix-command flakes" run github:ikskoder/seqnix -- check`). It prints the status and the findings when it is done. The first run downloads about 250 MB (the NVD feeds), reads the tracker slowly on purpose (2.5 seconds between pages), and can take from several minutes to half an hour (add `--backfill-days 10` to read only 10 days of tracker history instead of 90). It may say the check is incomplete: it fetches only part of the first data, and the next run goes on from there. It keeps its data in `~/.local/state/seqnix` and `~/.cache/seqnix`, and it may show a desktop notification. Delete both folders to remove every file it keeps (the build itself stays in the Nix store until the next garbage collection).

There is no binary cache: whenever your nixpkgs changes, the build compiles the tool and runs its tests against it, which takes a minute or two.

For scheduled checks, add this flake to the inputs of your configuration flake, so that it builds with your nixpkgs. The `main` branch holds released versions only.

```nix
inputs.seqnix = {
  url = "github:ikskoder/seqnix";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

With Home Manager, import the module in your Home Manager configuration.

```nix
{
  imports = [ inputs.seqnix.homeManagerModules.default ];
  services.seqnix = {
    enable = true;
    channels = { stable = "nixos-26.05"; unstable = "nixos-unstable"; };
    hints.update = "nix flake update && nixos-rebuild switch";
  };
}
```

With Home Manager, the check runs as that user, with its own state and notifications.

Without Home Manager, import the NixOS module in your NixOS configuration and use the same `services.seqnix` options.

```nix
{
  imports = [ inputs.seqnix.nixosModules.default ];
  services.seqnix = {
    enable = true;
    failureNotifications = "wheel";            # or "everyone"
    channels = { stable = "nixos-26.05"; };
  };
}
```

The NixOS module runs one check for the whole machine, as the system service `seqnix` under a system user of its own, however many people use the computer. Each user's own units then tell that user what it found (`seqnix deliver`, started when the service has written its results, and on a timer for reminders). Users read the results with the usual commands, keep their own ignores, and cannot start a check themselves: an administrator runs `systemctl start seqnix`. Use one of the two modules, not both.

The NixOS module needs two more things. `services.seqnix.failureNotifications` has no default: say who is told that the check failed or has not been complete for days, `"everyone"` or `"wheel"`. And `lockFile` and `classifier.keyFile` must be absolute paths: the service reads no home, systemd hands it exactly these two files (read as root, so keep the key in a folder only administrators can write). If you restricted `nix.settings.allowed-users`, add `"seqnix"` to it (the service asks the nix daemon which programs use a finding). `services.seqnix.ignore = [ { key = "..."; level = "high"; reason = "..."; } ];` hides findings for every user until their level rises (`seqnix show` prints the key of a finding). This works with Home Manager too.

Only `enable = true` is required to turn on the service (with the NixOS module, `failureNotifications` too). Seqnix guesses the channel from the system version. A system built from unstable with a flake reads like a release that does not exist yet: set `channels` there, or no check is full. To run the flake's own build with its pinned nixpkgs instead of one built with yours, set `services.seqnix.package = inputs.seqnix.packages.${pkgs.stdenv.hostPlatform.system}.default;` and drop the `follows` line. `services.seqnix.clipboard = false;` leaves out wl-copy, which only `seqnix export --copy` uses (it then takes a wl-copy already on your PATH, or prints the text). Set `channels` when using unstable through a flake, since the system version may look like a stable release. For labels without a configured channel, Seqnix uses recognizable refs from the lock inputs if provided. With neither channels nor lock inputs set, it guesses the channel from the running system version.

After activation, use `seqnix check` for an immediate first scan (with the NixOS module, `systemctl start seqnix` as an administrator). The first scan fetches the recent tracker history and the initial NVD copy, which can take several runs. By default the timer (a user timer with Home Manager, a system timer with the NixOS module) first fires about ten minutes after the user manager starts (after boot with the NixOS module), then ticks about every three hours (`services.seqnix.interval`). Full checks run about daily. The timer also gives Seqnix a chance to retry a check that was not complete, and to deliver missed notifications. When a source failed, it waits longer after each such check in a row (2, 4, 8, 16, then 20 hours, each until the next tick of the timer), so that a source that stays down does not cost a download of everything at every tick. Check the timer with `systemctl --user status seqnix.timer` and read the service log with `journalctl --user -u seqnix.service` (with the NixOS module: `systemctl status seqnix.timer` and `journalctl -u seqnix`).

What a check costs is on the second line of `seqnix status`: time, CPU, memory peak and disk written. On a desktop a check takes up to a minute and about 160 MB of memory, more on the day of the NVD scan. The unit runs at the lowest CPU and disk priority and is bounded to 1 GB of memory, above which the kernel takes back the page cache and slows it, and 2 GB, at which it is stopped and tried again at the next tick (`systemd.user.services.seqnix.Service.MemoryMax` with Home Manager, `systemd.services.seqnix.serviceConfig.MemoryMax` with the NixOS module, to raise them).

`seqnix settings --open` starts from the settings in effect, validates inputs as you type, and generates a `services.seqnix` block or JSON for you to copy. The modules write their configuration to the Nix store. `SEQNIX_CONFIG` can override it. Without a module or an override, Seqnix looks for `~/.config/seqnix/config.json` and then `/etc/seqnix/config.json`.

The default state directory is `~/.local/state/seqnix` and the default cache directory is `~/.cache/seqnix`. They follow `XDG_STATE_HOME` and `XDG_CACHE_HOME` when set. Findings, ignores, and generated HTML live in the state directory. With the NixOS module the service keeps its state in `/var/lib/seqnix` (only `status.json`, `findings.json` and `service-result` there are readable by users, by every local account: they say nothing such an account cannot work out alone, since the Nix store and `/run/current-system` are readable by everyone and the feeds are public) and its cache in `/var/cache/seqnix`, and each user's ignores, record of what they were told and pages stay in their own state directory.

To remove Seqnix, take the module and the flake input out of your configuration and rebuild, then delete its folders: `~/.local/state/seqnix` and `~/.cache/seqnix` (with the NixOS module `/var/lib/seqnix` and `/var/cache/seqnix`, and each user's `~/.local/state/seqnix`).

Questions, problems and ideas go to the issues of this repository.

## Optional: a model that judges the wording

Seqnix checks tracker wording for signs that a release itself was compromised, even without a KEV entry. The default built-in phrase matching can misread an ordinary vulnerability description such as "allows an attacker to install a backdoor", and it misses some real compromised releases. So without a model a phrase match is shown as "not confirmed" at high, never at critical.

You can let a decision model judge the wording. It answers a yes/no question with a probability. Seqnix has adapters for Google's Gemini Decisions API (`gemini`), TypeSafe AI's Jev (`jev`), Microsoft-Decision-1 in your Foundry resource (`microsoft`), Cloudflare's Clef on Workers AI (`cloudflare`), and a compatible loopback server (`local`). Live hosted testing has covered `gemini`. `microsoft` requires `url` and the deployment name in `model`. `cloudflare` requires `url` with the account ID. `local` requires a loopback HTTP `url`, and a `keyFile` only if the server asks for a key (sent as `Authorization: Bearer`).

```nix
services.seqnix.classifier = {
  provider = "gemini";                          # or "jev"
  keyFile = "~/.config/seqnix/classifier.key";  # holds the API key, chmod 600
};
```

- A hosted provider receives selected public tracker texts and synthetic control texts under your key. Selection depends on wording such as "malicious" or "backdoor". The classifier works independently of the installed inventory. With `local`, these requests stay on the machine.
- With a model configured, a confident "yes" can raise a finding to critical when the installed version is affected. If the version is unclear, the wording can raise it to high. A confident "no" drops the built-in pattern hit. An unsure answer or a hit of the built-in pattern without a usable model answer is shown as "not confirmed" at high, unless other evidence determines the level.
- The author of a record can still word it so that the model says yes.
- `maxPerRun` limits the number of tracker texts sent in a check (default 200, range 1 to 2000). Other texts wait for later checks. Give the service user a readable key file outside the Nix store with mode `0600`. With the NixOS module, give an absolute path in a folder only administrators can write: systemd reads the file as root and hands it to the system service.

## CVE records: when the tracker gives no versions

The tracker's copy can lack an upstream version range when a CVE record originally named only a distribution's own builds. The upstream project may add a range later. Seqnix requests the CVE record if any listed product lacks a usable range. A range for one product cannot fill in a missing range for another.

For these tracker entries, Seqnix uses the CVE author's entry for the upstream package and excludes distribution build numbers. The CVE record can resolve an unknown verdict to affected or not affected. Verdicts already established by the tracker take precedence. Single named versions are treated as examples. Versions outside the listed ranges stay unknown if the entry has no default status.

- The first check can make a few hundred small requests to the CVE Program (`cveawg.mitre.org`). Seqnix makes at most 1,000 record requests per check and schedules each record for refresh after seven to nine days, or after 30 to 32 days for a CVE numbered two years or more ago, whose record rarely changes.
- The requested CVEs come from the tracker list and are independent of the installed packages. The service sees the requested CVEs and timing.
- If the service is unreachable, Seqnix uses the records it already has. While a damaged local copy is being rebuilt, the run is marked incomplete. Tracker findings stay open and a closed tracker finding stays closed if the available evidence would reopen it only with an unknown version or an NVD range.

It is on by default. Use `services.seqnix.cveRecords = false;` (`cve_records` in JSON) to rely on the remaining version evidence from the tracker, its branch verdicts and qualifying NVD ranges.

## An update lag: what the release N days old holds

If you wait before taking a channel release, set `services.seqnix.updateDelayDays = 3;` (`update_delay_days` in JSON, range 1 to 365 days). The report compares the newest release eligible under that lag with the latest release. The finding card lists each installed version line, its verdict in each release, and the programs that use it. A row the newest release does not change is grey, and when the two releases hold the same versions they are drawn once. The badge above the tables summarizes whether the fix is in every line shown, in some, or in none. The terminal card also summarizes each eligible release.

Seqnix picks the newest release published at least that many days ago in the channel's current series. When a new series has no release old enough yet, the card says so. The channel table also shows how many commits an older release is behind when the release names contain comparable commit counts.

The release listing is cached for one day. Seqnix keeps the package index of the last few releases each channel had as its newest (about one a day for the length of the lag, at most ten: about 40 MB a channel with a lag of a few days, up to about 70 MB with a long one), so a release that turns old enough is usually at hand without a download. A release that was never the newest here (the channel released twice between two checks) is replaced by one at hand published at most two days before it. Otherwise, or while a critical or high finding is open, the exact release is downloaded (about 10 MB compressed). With strict privacy what is open plays no part. The requests depend on the channels and the lag.

The lag affects the report and the suggested target for pins. If the release listing fails, the card says "could not look" and Seqnix keeps any previously found release. This failure alone does not make the check incomplete.

## Which pin to move

Set `lockFile` and `lockInputs` (`lock_file` and `lock_inputs` in JSON) for advice based on the pinned nixpkgs revisions.

```nix
services.seqnix = {
  lockFile = "~/nixos-config/flake.lock";
  lockInputs = {
    stable = "nixpkgs";
    unstable = "nixpkgs-unstable";
  };
};
```

The keys are channel labels and the values are input names in your flake. Seqnix looks up each revision in the channel's releases and caches the package index. This adds the pin's age and release to the report where available. For tracker findings, a pin is a candidate to move when its release ships an installed version judged affected or unclear.

The advice prefers the newest release allowed by the update lag if it contains the fix and is at least as recent as the pin. Otherwise it considers the latest release of that channel. If a candidate pin has no usable target, Seqnix gives the general update advice. When all pins can be read and already ship fixed versions or omit the package, Seqnix may suggest rebuilding if the lock file is newer than the active system and at least one pin contains the fixed package.

An unrecognized pin, such as a frozen commit or a release from an older series, appears as "could not look". Requests to the release server can reveal which releases you have pinned, unless strict privacy is on. Seqnix reads the lock file for status and advice. You update the pins and rebuild the system yourself.

## Strict privacy

`services.seqnix.strictPrivacy = true;` (`strict_privacy` in JSON, off by default) is for a machine whose owner does not want any server to learn from Seqnix's requests what is installed or found here. With it on, the release of the update lag is chosen by the channels alone, whatever is open, and pins make no request: a pin is looked at only when it is on a release Seqnix holds anyway (the newest release of a channel, or the release of the update lag). Other pins show "not looked at (strict privacy)" and the advice is the general one, never "rebuild".

What it costs: with pins, the pin advice mostly stops working, because a lock file rarely pins exactly the release Seqnix holds.

What it does not hide:

- The NixOS binary cache (cache.nixos.org) sees every package this machine downloads when you update or rebuild, and the channels' release server belongs to the same project. Strict privacy matters most against a network observer and for a machine that builds from a cache of its own.
- Your internet provider and your DNS server see which servers Seqnix asks and when (the server names are not encrypted in TLS), and every server sees your IP address. curl gets the `https_proxy` and `no_proxy` variables of the unit's environment (`systemd.services.seqnix.environment` with the NixOS module), so a proxy can stand in for your address.
- Every request names Seqnix in its User-Agent. A check that is due when the machine starts runs about 10 minutes after boot (with home-manager, after you log in), which tells when it started.
- A hosted wording classifier ties the texts to your key, though which texts are sent never depends on what is installed.
- A link opened from the report tells that site which finding you are reading.
- After a check where a source failed, the next one comes sooner than a day later. The NVD scan can fail for a reason of this machine (an installed package without its `.drv` file), so the rhythm of the checks says that much.
- The tracker sees the time of the previous check in the `changed_since` filter, rounded to seconds with a small overlap. This can link checks across a change of IP address.

## What it does not see

The inventory excludes Docker and Podman images, Flatpak, AppImage, `nix develop` environments, project dependencies such as Cargo and npm packages, and firmware. Findings show what is in the system closures. They do not establish whether a service is running or reachable. Detection depends on published advisories and package data.

## Other tools

No single part of Seqnix is new: the data it reads is public and other tools read some of it too. What none of them does, as far as we know, is put it together for one running machine: report only what is exploited and installed here, say whether an update of your channel fixes it, and do that on its own every day.

| | Seqnix | vulnix | vulnxscan (sbomnix) | Grype with Syft | nixpkgs security tracker |
|---|---|---|---|---|---|
| What it is | a background check of this machine | a command | a command, mostly for CI | a general scanner with Nix support | a website |
| What it looks at | the running system, the booted one and the next one | a store path or the current system | a flake or store path, or an SBOM | a directory or image, the Nix store included | all of nixpkgs |
| How a CVE is tied to a package | a person in the tracker or an exact KEV product, NVD names only as a fallback | package name against NVD | package name against NVD, Grype and OSV (OSV without the ecosystem) | name and version against NVD (CPE) | a person |
| Exploited in the wild (KEV, EPSS) | decides what notifies | KEV marked with `--kev`, not a filter | only inside the Grype part | shown, not a filter | no |
| Does updating help | yes, from the channel's package list, with the pin and the update lag | no | no (nixpkgs pull requests as links to read) | no | no |
| Runs by itself and notifies | yes (timer, desktop notification) | no | no | no | per-package subscriptions (prototype) |
| What a desktop gets | a handful of findings | hundreds of matches | hundreds of matches | hundreds of matches | not per machine |
| What leaves the machine | public data only, never the package list | NVD and KEV downloads only | the OSV part sends package names and versions | database download only | nothing to send |

When another tool fits better:

- You want every known CVE of a closure, for an audit or a compliance report: [vulnix](https://github.com/nix-community/vulnix/blob/master/doc/vulnix.1.md) or [Grype](https://oss.anchore.com/docs/architecture/grype/) (its [Nix support](https://oss.anchore.com/docs/capabilities/nix/)). Seqnix keeps the rest in its history, but its job is to stay quiet.
- You check a build in CI, or a CycloneDX SBOM: [vulnxscan](https://github.com/tiiuae/sbomnix/blob/main/doc/vulnxscan.md). Seqnix looks only at the systems of the machine it runs on.
- You maintain packages and triage CVEs for nixpkgs: the [tracker](https://github.com/NixOS/nix-security-tracker) itself. Seqnix reads it and depends on that work.

Earlier projects do not look at one machine either: nix-vulnerability-scanner lists the vulnerabilities of whole channels, nvs calls itself experimental. The `knownVulnerabilities` mark of nixpkgs (nixpkgs refuses to evaluate an "insecure" package unless it is allowed) covers only what a maintainer marked, and Seqnix reads those marks too.

## Why it uses no third-party Rust crates

The Rust workspace contains `seqnix` and `nvdscan`, with no crates from crates.io: JSON, the phrase patterns, SHA-256 and date arithmetic are written here instead of taken from the usual libraries (`serde_json`, `regex`). This is a choice between two risks.

A malicious dependency runs its code with your rights: while the tool is built (Rust build scripts and macros run at that moment) and then every day inside the tool, which has network access and can read your home directory. It would do that on every machine that installs seqnix. For a tool whose job is to warn about compromised packages, this is the worst outcome there is. Pinning exact versions does not remove that risk: a dependency is only as safe as the reading of it, and `regex` alone, with `regex-automata` and `regex-syntax`, is tens of thousands of lines to read again at every update. Waiting before taking a new version helps against a backdoor that is found quickly, as the one in xz was found a month after its release, and proves nothing about one that is not: the person behind it spent two years earning the trust to plant it.

A mistake in our own parsing cannot run code. The workspace forbids `unsafe`, and Clippy refuses the operations that can panic (unchecked indexing, `unwrap`, arithmetic that can overflow), with a few marked exceptions for date arithmetic, each with a comment that shows why it cannot overflow. A crafted feed can lead to a wrong answer or a failed source, and anything the tool does not understand is "could not look", never "nothing found". Download sizes, nesting depth and the number of values in a downloaded JSON document are limited, so a crafted file cannot exhaust memory either. The systemd service also restricts filesystem writes and privileges.

The hard parts are not reinvented: downloads, gzip and brotli go through `curl`, `gzip` and `brotli` from nixpkgs, which the system trusts and updates anyway. The Nix wrapper calls them and `notify-send` by their exact store paths and puts `wl-copy` on PATH.

The optional development recipes compare the JSON parser with Python's `json` using JSONTestSuite and feed copies (`just port-json`), and the wording patterns with Python's `re` using tracker texts and generated inputs (`just port-phrases`). Other recipes compare time zones and NVD name matching with independent references. Python is used for development checks and fixtures. The installed CLI runs without it. [Development recipes](justfile)

## Development

With Nix, run the full flake checks or build the package from a checkout.

```bash
nix flake check
nix build .#seqnix
```

Both commands require the unit tests, the CLI selftest and the offline scenarios to pass. `nix flake check` also opens the report and settings pages in headless Chromium, checks formatting, runs Clippy, and verifies the Nix option rules against the settings samples. The page check is not part of the package, so an installation never downloads a browser.

Without Nix, use the Rust toolchain specified in [Cargo.toml](Cargo.toml) with rustfmt and Clippy, plus `just`, Python 3, curl 8.3 or later, gzip, brotli, and Chromium.

```bash
just rust       # formatting, the lints that refuse panics, the unit tests
just selftest   # version comparison, constraint parsing, and store-name parsing
just test       # scenarios on generated fixtures, no network, then the report and settings pages in headless chromium
just test-all   # all three recipes
```

## License

[MIT](LICENSE).
