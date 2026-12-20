#!/usr/bin/env python3
"""The state of the demo report (docs/demo.html, `just demo-page`): an
ordinary NixOS desktop with GNOME as it stood on 2026-11-29 16:00 UTC.

The machine: it ran nixos-26.05.8477.062346a6d85b (published 2026-08-26)
until 2026-10-28, when it was updated to nixos-26.05.12707.718f670e8453
(2026-10-27) and restarted; that is still the system it booted. On
2026-11-17 it switched to nixos-26.05.14561.b349185bb79c (2026-11-16),
which its flake lock pins as "stable", without a restart since. The
settings name the channels nixos-26.05 and nixos-unstable and an update
lag of 3 days.

Everything with a CVE-2026 number or a NIXPKGS-2026 code is real, taken
from its source before it was written down:
- The nixpkgs security tracker issues (tracker.security.nixos.org, the
  API's copy of 2026-11-29): code, title, creation time, GitHub issue and
  its state, each CVE's title, CVSS and the version constraints the
  verdicts below follow (ISSUES). The GitHub states are the one word the
  API sends, read again on 2026-12-05; the Wireshark issue was closed on
  2026-11-21 (GitHub), so it was closed on the day shown too.
- KEV (CISA's catalogue as released 2026-11-27): CVE-2026-111497 (Google
  Brotli) added 2026-10-27, due 2026-11-10; CVE-2026-123158 (OpenBSD
  OpenSSH) added 2026-11-09, due 2026-11-12; CVE-2026-125350 (Google
  Chromium) added 2026-11-10, due 2026-11-24. None is known to be used by
  ransomware. 1808 entries, 32 about the kernel.
- EPSS of 2026-11-29 for every CVE here (FIRST's API with
  date=2026-11-29, the same numbers as the day's file), and the score of
  CVE-2026-111497 on 2026-10-23 (0.0048) and 2026-10-27 (0.55483).
- The NVD's ranges: CVE-2026-123158 openssh before 10.6, 10.6 and 10.6-p1
  (so 10.5p1 is affected and 10.6p2 is not named); CVE-2026-125350 chrome
  before 157.0.8103.50.
- Release names and dates are those of the NixOS release bucket, and
  every version is the one that release's packages.json holds: the
  newest stable release on the day nixos-26.05.15358.2ced669bc364
  (2026-11-28), the newest 3 days old nixos-26.05.15079.0dc498bfe49b
  (2026-11-23), the newest unstable nixos-27.05pre1131287.78cc855faf43
  (2026-11-28, the first of the 27.05 series, so none of it is 3 days
  old yet). The insecure marks of olm 3.2.16 and python 2.7.18.12 are in
  the index of nixos-26.05.15358.
- The kernels (6.18.57 booted, 6.18.63 current) are past the fix of every
  kernel entry in KEV: the demo has no kernel finding because there was
  none to have.

Made up: the programs that use each package, the counts in the status
rows, the dates a finding was found where no source fixes them, the
ignore and its reason, and everything numbered CVE-2099-... or
NIXPKGS-2099-..., there to show the rest of the report. The source "CVE
records" fails on purpose, to show a source that could not be read.
Nothing here comes from a real machine.

Run: python3 -I tests/demo_fixture.py <state dir>
The page is then built with SEQNIX_STATE=<state dir> SEQNIX_TEST_NOW=<NOW>
SEQNIX_TEST_DEMO=1 TZ=UTC seqnix html (see `just demo-page`).
"""

import json
import os
import sys
from datetime import datetime, timedelta, timezone

OUT = sys.argv[1]
NOW = datetime(2026, 11, 29, 16, tzinfo=timezone.utc)


def at(days=0, hours=0):
    return (NOW + timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def day(text):
    """A finding's time on a given day, 09:00 UTC, the morning check."""
    return text + "T09:00:00Z"


STABLE = "nixos-26.05.15358.2ced669bc364"           # 2026-11-28
STABLE_LAG = "nixos-26.05.15079.0dc498bfe49b"       # 2026-11-23, the newest 3 days old
STABLE_PIN = "nixos-26.05.14561.b349185bb79c"       # 2026-11-16, the lock's stable pin and the current system
UNSTABLE = "nixos-27.05pre1131287.78cc855faf43"     # 2026-11-28
BOTH = ["booted", "current"]
BOOTED = ["booted"]
CURRENT = ["current"]
CHECKED = at(hours=-7)

findings = {}
next_id = [1]
WORD = {"watch": "medium", "info": "low"}

# The tracker issues used here, as the tracker's API gives them: title,
# creation time, GitHub issue and its state, and per CVE its title, CVSS
# and the EPSS score and percentile of 2026-11-29.
ISSUES = {
    "NIXPKGS-2026-3162": {"title": "Out-of-Bounds Write in Google Brotli Decoder", "created": "2026-10-23T11:33:10.566245Z", "gh": 577796, "gh_state": "ISSUE_COMPLETED", "cves": [
        ("CVE-2026-111497", "Out-of-Bounds Write in Google Brotli Decoder", [9.2, "CRITICAL", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"], [0.99987, 0.99991]),
    ]},
    "NIXPKGS-2026-3405": {"title": "gst_all_1.gst-plugins-good: security issues < 1.28.6", "created": "2026-11-07T12:03:16.333550Z", "gh": 584449, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-73472", "Gstreamer1-plugins-good: gstreamer: integer overflow in avidemux superindex/subindex parsing leading to out-of-bounds read", [6.1, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:H"], [0.00179, 0.04415]),
        ("CVE-2026-73473", "Gstreamer1-plugins-good: gstreamer: missing subindex entry count validation in avidemux leading to denial of service", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00172, 0.03842]),
        ("CVE-2026-73471", "Gstreamer1-plugins-good: gstreamer: out-of-bounds read in avidemux nikon metadata tag parsing", [6.1, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:H"], [0.00171, 0.03706]),
    ]},
    "NIXPKGS-2026-3072": {"title": "cups: security issues < 2.4.20", "created": "2026-10-16T09:58:10.478286Z", "gh": 574783, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-55453", "CUPS ipp backend status-line injection can update queue PPD and lead to conditional RCE as lp via foomatic-rip", [3.3, "LOW", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L"], [0.00204, 0.05858]),
        ("CVE-2026-61702", "OpenPrinting CUPS: root-side banner file disclosure", [5.3, "MEDIUM", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"], [0.00466, 0.32425]),
        ("CVE-2026-55480", "CUPS copy_model() creates a predictable PPD tempfile without O_EXCL/O_NOFOLLOW (symlink TOCTOU, lp → root)", [5.7, "MEDIUM", "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:N/I:H/A:H"], [0.00178, 0.04361]),
        ("CVE-2026-55467", "CUPS fax option values bypass the CVE-2026-34980 control-character sanitizer (incomplete fix)", [2.5, "LOW", "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L"], [0.00176, 0.04266]),
    ]},
    "NIXPKGS-2026-2738": {"title": "FFmpeg before 9.0 has a signed integer overflow in libavformat/mov.c. …", "created": "2026-09-24T08:51:48.351562Z", "gh": 566439, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-96611", "", [6.9, "MEDIUM", "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L"], [0.00159, 0.02645]),
    ]},
    "NIXPKGS-2026-3041": {"title": "ImageMagick before 7.1.2-33 and 6.9.13-58 Heap Buffer Underwrite in PICT Decoder", "created": "2026-10-15T07:03:55.872146Z", "gh": 574310, "gh_state": "ISSUE_COMPLETED", "cves": [
        ("CVE-2026-109964", "ImageMagick before 7.1.2-33 and 6.9.13-58 Heap Buffer Underwrite in PICT Decoder", [6.3, "MEDIUM", "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"], [0.00439, 0.30099]),
    ]},
    "NIXPKGS-2026-3674": {"title": "GNOME libxml2 2.9.10 through 2.15.4 Use-After-Free in xmlValidatePopElement", "created": "2026-11-27T13:55:44.036050Z", "gh": 594137, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-137072", "GNOME libxml2 2.9.10 through 2.15.4 Use-After-Free in xmlValidatePopElement", [5.8, "MEDIUM", "CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:P/VC:L/VI:N/VA:H/SC:N/SI:N/SA:N"], [0.00264, 0.11371]),
    ]},
    "NIXPKGS-2026-3574": {"title": "gnutls: security issues < 3.8.14", "created": "2026-11-19T12:34:16.363740Z", "gh": 590439, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-127231", "gnutls: double free in X.509 name constraints deinitialization after failed memory allocation", [5.9, "MEDIUM", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"], [0.00315, 0.1686]),
        ("CVE-2026-127040", "gnutls: denial of service via memory allocation failure in RSA-PSK ClientKeyExchange", [5.9, "MEDIUM", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"], [0.00492, 0.35122]),
        ("CVE-2026-127039", "gnutls: denial of service via certificate authentication info reallocation failure", [5.9, "MEDIUM", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"], [0.00358, 0.21909]),
    ]},
    "NIXPKGS-2026-2571": {"title": "glibc: security issues GLIBC-SA-2026-0017 and GLIBC-SA-2026-0018", "created": "2026-09-15T06:56:26.352531Z", "gh": 563466, "gh_state": "ISSUE_COMPLETED", "cves": [
        ("CVE-2026-19542", "Stack-based out-of-bounds write in tdelete during tree rebalancing", [5.6, "MEDIUM", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"], [0.00226, 0.07858]),
        ("CVE-2026-19499", "Buffer overflow in strfmon and strfmon_l right-justification padding", [7.7, "HIGH", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:H"], [0.00376, 0.23535]),
    ]},
    "NIXPKGS-2026-3649": {"title": "wpa_supplicant 2.7 through 2.12 EAP-FAST Authentication Bypass via wolfSSL Zero Master Secret", "created": "2026-11-27T13:49:23.205366Z", "gh": 594112, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-137307", "wpa_supplicant 2.7 through 2.12 EAP-FAST Authentication Bypass via wolfSSL Zero Master Secret", [5, "MEDIUM", "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"], [0.00492, 0.35174]),
    ]},
    "NIXPKGS-2026-3056": {"title": "util-linux mount target TOCTOU allows local privilege escalation", "created": "2026-10-15T09:56:23.507467Z", "gh": 574389, "gh_state": "ISSUE_COMPLETED", "cves": [
        ("CVE-2026-53613", "util-linux mount target TOCTOU allows local privilege escalation", [7, "HIGH", "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"], [0.00128, 0.0117]),
    ]},
    "NIXPKGS-2026-3533": {"title": "Poppler through 26.11.0 Uncontrolled Memory Allocation via Forged HTTP Content-Length", "created": "2026-11-19T11:03:31.102061Z", "gh": 590372, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-131844", "Poppler through 26.11.0 Uncontrolled Memory Allocation via Forged HTTP Content-Length", [7.1, "HIGH", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"], [0.00467, 0.32571]),
    ]},
    "NIXPKGS-2026-3134": {"title": "Gimp: gimp: heap out-of-bounds read/write in psd thumbnail loader (load_resource_1033)", "created": "2026-10-22T11:39:40.946217Z", "gh": 577321, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-112257", "Gimp: gimp: heap out-of-bounds read/write in psd thumbnail loader (load_resource_1033)", [7.8, "HIGH", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"], [0.00196, 0.05334]),
    ]},
    "NIXPKGS-2026-2932": {"title": "M17n-lib: null-pointer write in read_mtext_element() on malformed utf-8", "created": "2026-10-08T08:09:56.351224Z", "gh": 571644, "gh_state": "ISSUE_OPENED", "cves": [
        ("CVE-2026-107169", "M17n-lib: null-pointer write in read_mtext_element() on malformed utf-8", [6.2, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"], [0.0016, 0.02785]),
    ]},
    "NIXPKGS-2026-2727": {"title": "flatpak: security issues < 1.18.1", "created": "2026-09-24T06:49:08.950433Z", "gh": 566406, "gh_state": "ISSUE_COMPLETED", "cves": [
        ("CVE-2026-96808", "", [7.4, "HIGH", "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"], [0.00115, 0.00585]),
        ("CVE-2026-96276", "Flatpak: flatpak: arbitrary write in host context via flatpak build-init", [9.8, "CRITICAL", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"], [0.00545, 0.39358]),
        ("CVE-2026-90616", "", [7.4, "HIGH", "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"], [0.00176, 0.04266]),
        ("CVE-2026-96275", "Flatpak: flatpak: arbitrary write access as root via extra-data extraction", [8.8, "HIGH", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"], [0.00608, 0.43291]),
        ("CVE-2026-96807", "", [4, "MEDIUM", "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:L"], [0.00143, 0.01816]),
    ]},
    "NIXPKGS-2026-2824": {"title": "OpenSSL: security updates 2029-09-29", "created": "2026-09-30T10:05:47.548854Z", "gh": 568556, "gh_state": "ISSUE_COMPLETED", "cves": [
        ("CVE-2026-54875", "Non-Constant-Time SM2 Scalar Multiplication on ARM64 and RISC-V", [3.7, "LOW", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"], [0.00488, 0.34798]),
        ("CVE-2026-75806", "Unauthenticated and Undersized DTLS 1.2 AEAD Record Causes DoS", [5.3, "MEDIUM", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"], [0.01198, 0.68083]),
        ("CVE-2026-54872", "Timing Side-Channel in Scalar Multiplication for Non-NIST EC Curves", [3.7, "LOW", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"], [0.00482, 0.34041]),
        ("CVE-2026-75805", "NULL Pointer Dereference in CMP Client Revocation Response Handling", [5.3, "MEDIUM", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"], [0.00365, 0.22569]),
        ("CVE-2026-54873", "QUIC STREAM Fragment Metadata DoS", None, [0.0071, 0.49255]),
        ("CVE-2026-84782", "DTLS Retransmits Handshake Messages From a Stale Buffer Offset", [8.2, "HIGH", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H"], [0.0089, 0.57259]),
        ("CVE-2026-75804", "QUIC Connection-Level Flow Control is Not Enforced for Streams", [5.3, "MEDIUM", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"], [0.0054, 0.38998]),
        ("CVE-2026-42772", "Potential CPU DoS via O(n^2) Fragment Reassembly in QUIC", None, [0.00489, 0.3483]),
        ("CVE-2026-35189", "Excessive Memory Allocation in Relative CRLDP Processing", None, [0.00378, 0.23681]),
        ("CVE-2026-84784", "QUIC: Unbounded RETIRE_CONNECTION_ID Backlog", [7.5, "HIGH", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"], [0.00619, 0.44033]),
        ("CVE-2026-35191", "QUIC Unvalidated Amplification Credit may be Over Accounted", None, [0.00738, 0.50606]),
        ("CVE-2026-77696", "Timing Side-Channel in SM2 Signature Generation", [3.7, "LOW", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"], [0.00446, 0.30691]),
    ]},
    "NIXPKGS-2026-3598": {"title": "Wireshark: security issues <4.6.10", "created": "2026-11-21T13:13:12.983344Z", "gh": 591298, "gh_state": "ISSUE_COMPLETED", "cves": [
        ("CVE-2026-130437", "Divide By Zero in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02201]),
        ("CVE-2026-130451", "Loop with Unreachable Exit Condition ('Infinite Loop') in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02203]),
        ("CVE-2026-130453", "Uncontrolled Recursion in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02198]),
        ("CVE-2026-130447", "NULL Pointer Dereference in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02194]),
        ("CVE-2026-130442", "Heap-based Buffer Overflow in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02196]),
        ("CVE-2026-130446", "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow') in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02194]),
        ("CVE-2026-130461", "NULL Pointer Dereference in Wireshark", [6.5, "MEDIUM", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00367, 0.22725]),
        ("CVE-2026-130438", "Access of Resource Using Incompatible Type ('Type Confusion') in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02197]),
        ("CVE-2026-130434", "Memory Allocation with Excessive Size Value in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.022]),
        ("CVE-2026-130468", "Heap-based Buffer Overflow in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.0017, 0.03659]),
        ("CVE-2026-130464", "Buffer Over-read in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.022]),
        ("CVE-2026-130440", "Out-of-bounds Read in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.022]),
        ("CVE-2026-130439", "Uncontrolled Recursion in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02197]),
        ("CVE-2026-130459", "Inefficient Algorithmic Complexity in Wireshark", [4.7, "MEDIUM", "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00123, 0.00944]),
        ("CVE-2026-130455", "Integer Overflow or Wraparound in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02197]),
        ("CVE-2026-130435", "Use After Free in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02194]),
        ("CVE-2026-130443", "Use After Free in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02196]),
        ("CVE-2026-130441", "Stack-based Buffer Overflow in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02195]),
        ("CVE-2026-130462", "Inefficient Algorithmic Complexity in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02205]),
        ("CVE-2026-130466", "Out-of-bounds Read in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02201]),
        ("CVE-2026-130469", "Use After Free in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02205]),
        ("CVE-2026-130456", "Out-of-bounds Read in Wireshark", [4.7, "MEDIUM", "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00133, 0.01392]),
        ("CVE-2026-130467", "Out-of-bounds Read in Wireshark", [4.7, "MEDIUM", "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02187]),
        ("CVE-2026-130450", "Improperly Controlled Sequential Memory Allocation in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02203]),
        ("CVE-2026-130460", "NULL Pointer Dereference in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02204]),
        ("CVE-2026-130465", "Inefficient Algorithmic Complexity in Wireshark", [4.7, "MEDIUM", "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00123, 0.00943]),
        ("CVE-2026-130445", "Integer Overflow or Wraparound in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02202]),
        ("CVE-2026-130454", "Heap-based Buffer Overflow in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02203]),
        ("CVE-2026-130457", "Uncontrolled Recursion in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02204]),
        ("CVE-2026-130449", "Integer Overflow or Wraparound in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02203]),
        ("CVE-2026-130452", "Access of Resource Using Incompatible Type ('Type Confusion') in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00148, 0.0205]),
        ("CVE-2026-133625", "Out-of-bounds Read in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02196]),
        ("CVE-2026-133624", "Missing Initialization of a Variable in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00163, 0.03056]),
        ("CVE-2026-130458", "NULL Pointer Dereference in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02204]),
        ("CVE-2026-130444", "Access of Resource Using Incompatible Type ('Type Confusion') in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02199]),
        ("CVE-2026-130436", "Memory Allocation with Excessive Size Value in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02201]),
        ("CVE-2026-130463", "Missing Initialization of a Variable in Wireshark", [5.5, "MEDIUM", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"], [0.00151, 0.02201]),
    ]},
}


def finding(key, level, ftype, pname, *, source="tracker", state="open", title="", installed, cves=(),
            confidence="confirmed", fix=None, users=None, version_users=None, events=None, found, **extra):
    fid = f"SQ-{next_id[0]:04d}"
    next_id[0] += 1
    events = events or [{"at": found, "text": f"found, level: {WORD.get(level, level)}"}]
    told = level in ("critical", "high")
    # Told at the event that brought it to its level.
    told_at = next((e["at"] for e in reversed(events) if e["text"].endswith(WORD.get(level, level))), found)
    f = {
        "id": fid, "key": key, "state": state, "first_seen": found, "events": events,
        "notified_level": level if told else None, "notified_at": told_at if told else None,
        "source": source, "type": ftype, "level": level, "pname": pname, "title": title,
        "installed": installed, "cves": list(cves), "confidence": confidence, "refs": {},
        "fix": fix or {}, "last_seen": CHECKED, "roots_present": sorted({r for row in installed for r in row["roots"]}),
        "needs_reboot": False, "built_fixed": False,
    }
    if users is not None:
        f["users"] = users
    if version_users is not None:
        f["version_users"] = version_users
    f.update(extra)
    findings[key] = f
    return f


def row(version, verdict, pname=None, roots=BOTH):
    r = {"version": version, "verdict": verdict, "roots": roots}
    if pname:
        r["pname"] = pname
    return r


def cve(cid, *, kev=None, epss=None, cvss=None, verdict="affected", title="", **more):
    c = {"id": cid, "verdict": verdict, "mal": False, "mal_maybe": False,
         "kev": {"added": kev, "ransom": False} if kev else None, "epss": epss, "cvss": cvss, "title": title}
    c.update(more)
    return c


def tracker(code, level, ftype, pname, attrs, *, verdicts=None, kev=None, **kw):
    """A finding of one real tracker issue: its CVEs, title and links as
    ISSUES has them, each CVE's verdict "affected" unless `verdicts` says."""
    it = ISSUES[code]
    rows = [cve(cid, title=t, cvss=cv, epss=ep, verdict=(verdicts or {}).get(cid, "affected"),
                kev=(kev or {}).get(cid)) for cid, t, cv, ep in it["cves"]]
    return finding(f"T:{code}:{pname}", level, ftype, pname, title=it["title"], cves=rows, attrs=attrs,
                   refs={"code": code, "gh": it["gh"], "gh_state": it["gh_state"], "gh_seen": CHECKED,
                         "created": it["created"]}, **kw)


def fix(stable, unstable):
    return {"stable": {"release": STABLE, "rows": [list(r) for r in stable]},
            "unstable": {"release": UNSTABLE, "rows": [list(r) for r in unstable]}}


def releases(newest, lagged):
    """The update lag of 3 days (delayed.rs): the newest stable release and
    the newest one 3 days old, as the findings store them. Unstable has no
    release 3 days old yet (its 27.05 series began 2026-11-28)."""
    def part(release, published, rows):
        return {"release": release, "published": published, "rows": [list(r) for r in rows]}
    return {"stable": {"days": 3, "newest": part(STABLE, "2026-11-28T19:32:17Z", newest),
                       "delayed": part(STABLE_LAG, "2026-11-23T12:46:28Z", lagged)}}


def same_everywhere(*rows):
    """Fix rows and update-lag rows that are the same in every release."""
    return {"fix": fix(rows, rows), "releases": releases(rows, rows)}


# ── Critical ─────────────────────────────────────────────────────────────
# Brotli: the booted system still has 1.2.0, the current one 1.2.1. Found
# when the tracker issue came (EPSS 0.0048 then: medium, a front-line
# package), critical from the day it entered KEV.
BROTLI = [("brotli", "1.2.1", "unaffected")]
tracker("NIXPKGS-2026-3162", "critical", "exploited", "brotli", ["brotli"],
        kev={"CVE-2026-111497": "2026-10-27"},
        installed=[row("1.2.0", "affected", roots=BOOTED), row("1.2.1", "unaffected", roots=CURRENT)],
        users="system-wide", version_users={"brotli 1.2.0": "system-wide", "brotli 1.2.1": "system-wide"},
        found=day("2026-10-23"),
        events=[{"at": day("2026-10-23"), "text": "found, level: medium"},
                {"at": day("2026-10-27"), "text": "level raised: medium → critical"}],
        exposure={"gens": 6, "of": 6, "unread": 0, "skipped": 0, "first": 61, "last": 66,
                  "since": "2026-05-31", "until": "2026-11-17", "oldest_kept": 61},
        **same_everywhere(*BROTLI))

# OpenSSH: KEV names the package itself, and the NVD's range shows the
# booted 10.5p1 affected; 10.6p2 is outside every range, so it stays
# unclear (matching.rs, kev-family with nvd_raise).
SSH = "OpenBSD OpenSSH Unexpected Status Code or Return Value Vulnerability"
finding("K:CVE-2026-123158", "critical", "exploited", "openssh", source="kev-family", title=SSH,
        installed=[row("10.5p1", "affected", pname="openssh", roots=BOOTED),
                   row("10.6p2", "unknown", pname="openssh", roots=CURRENT)],
        cves=[{"id": "CVE-2026-123158", "verdict": "affected", "kev": {"added": "2026-11-09", "ransom": False},
               "epss": None, "cvss": None, "title": SSH, "nvd": True}],
        confidence="nvd-range", family="openssh", members=["openssh"],
        fix=fix([("openssh", "10.6p2", "same")], [("openssh", "10.6p2", "same")]),
        users=["openssh"], version_users={"openssh 10.5p1": ["openssh"], "openssh 10.6p2": ["openssh"]},
        found=day("2026-11-09"))

# ── High ─────────────────────────────────────────────────────────────────
# Chromium: KEV names the engine, so every installed program built on it
# is listed and none is confirmed (the NVD's chrome range is not about
# these programs).
CHR = "Google Chromium Use-After-Free Vulnerability"
fam = [("chromium", "156.0.8078.47", BOOTED), ("chromium", "157.0.8103.78", CURRENT), ("obsidian", "1.13.7", BOTH),
       ("signal-desktop", "8.31.0", BOOTED), ("signal-desktop", "8.32.0", CURRENT), ("vscode", "1.119.0", BOTH)]
finding("K:CVE-2026-125350", "high", "advisory", "Chromium engine", source="kev-family", title=CHR,
        installed=[row(v, "unknown", pname=p, roots=r) for p, v, r in fam],
        cves=[{"id": "CVE-2026-125350", "verdict": "unknown", "kev": {"added": "2026-11-10", "ransom": False},
               "epss": None, "cvss": None, "title": CHR}],
        confidence="manual", family="Chromium engine", members=["chromium", "obsidian", "signal-desktop", "vscode"],
        fix=fix([("chromium", "158.0.8127.88", "newer"), ("obsidian", "1.13.7", "same"),
                 ("signal-desktop", "8.36.0", "newer"), ("vscode", "1.119.0", "same")],
                [("chromium", "158.0.8127.88", "newer"), ("obsidian", "1.15.1", "newer"),
                 ("signal-desktop", "8.36.0", "newer"), ("vscode", "1.148.0", "newer")]),
        users=["chromium", "obsidian", "signal-desktop", "vscode"],
        version_users={f"{p} {v}": [p] for p, v, _ in fam},
        found=day("2026-11-10"))

# Made up: a hit of the built-in pattern that no model confirmed.
finding("T:NIXPKGS-2099-0142:exiv2", "high", "malicious-unconfirmed", "exiv2",
        title="A crafted image lets an attacker install a backdoor through the metadata writer",
        installed=[row("0.28.9", "affected")],
        cves=[cve("CVE-2099-0142", epss=[0.0009, 0.38], cvss=[7.8, "HIGH", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"],
                  title="A crafted image lets an attacker install a backdoor through the metadata writer", mal_maybe=True)],
        attrs=["exiv2"], fix=fix([("exiv2", "0.28.9", "affected")], [("exiv2", "0.28.9", "affected")]),
        users=["gimp", "shotwell"], version_users={"exiv2 0.28.9": ["gimp", "shotwell"]},
        found=day("2026-11-26"))

# ── Medium ───────────────────────────────────────────────────────────────
FF_STABLE = [("ffmpeg", "8.1.3", "affected"), ("ffmpeg_4", "4.4.8", "affected")]
FF_UNSTABLE = [("ffmpeg", "9.0.2", "unaffected"), ("ffmpeg_4", "4.4.8", "affected")]
tracker("NIXPKGS-2026-2738", "watch", "frontline", "ffmpeg", ["ffmpeg", "ffmpeg_4"],
        installed=[row("4.4.8", "affected"), row("8.1.2", "affected", roots=BOOTED), row("8.1.3", "affected", roots=CURRENT)],
        fix=fix(FF_STABLE, FF_UNSTABLE), releases=releases(FF_STABLE, FF_STABLE),
        users=["firefox", "mpv", "nautilus", "obs-studio"],
        version_users={"ffmpeg 4.4.8": ["obs-studio"], "ffmpeg 8.1.2": ["firefox", "mpv", "nautilus"],
                       "ffmpeg 8.1.3": ["firefox", "mpv", "nautilus"]},
        found=day("2026-09-24"))

GST = "gst_all_1.gst-plugins-good"
tracker("NIXPKGS-2026-3405", "watch", "frontline", "gst-plugins-good", [GST],
        installed=[row("1.26.11", "affected")],
        fix=fix([(GST, "1.26.11", "affected")], [(GST, "1.28.9", "unaffected")]),
        releases=releases([(GST, "1.26.11", "affected")], [(GST, "1.26.11", "affected")]),
        users=["loupe", "nautilus", "showtime"], version_users={"gst-plugins-good 1.26.11": ["loupe", "nautilus", "showtime"]},
        found=day("2026-11-07"))

tracker("NIXPKGS-2026-3674", "watch", "frontline", "libxml2", ["libxml2"],
        installed=[row("2.15.4", "affected")], users="system-wide", version_users={"libxml2 2.15.4": "system-wide"},
        found=day("2026-11-27"), **same_everywhere(("libxml2", "2.15.4", "affected")))

# "Through 2.44" says nothing of 2.44-57: unstable's version stays unclear.
GLIBC = [("glibc", "2.42-103", "affected")]
tracker("NIXPKGS-2026-2571", "watch", "frontline", "glibc", ["glibc"],
        installed=[row("2.42-100", "affected", roots=BOOTED), row("2.42-103", "affected", roots=CURRENT)],
        fix=fix(GLIBC, [("glibc", "2.44-57", "unknown")]), releases=releases(GLIBC, GLIBC),
        users="system-wide", version_users={"glibc 2.42-100": "system-wide", "glibc 2.42-103": "system-wide"},
        found=day("2026-09-15"))

tracker("NIXPKGS-2026-3574", "watch", "frontline", "gnutls", ["gnutls"],
        installed=[row("3.8.13", "affected")], users=["gnome-online-accounts", "networkmanager", "wget"],
        version_users={"gnutls 3.8.13": ["gnome-online-accounts", "networkmanager", "wget"]},
        found=day("2026-11-19"), **same_everywhere(("gnutls", "3.8.13", "affected")))

tracker("NIXPKGS-2026-3649", "watch", "frontline", "wpa_supplicant", ["wpa_supplicant"],
        installed=[row("2.12", "affected")], users=["wpa_supplicant"], version_users={"wpa_supplicant 2.12": ["wpa_supplicant"]},
        found=day("2026-11-27"), **same_everywhere(("wpa_supplicant", "2.12", "affected")))

# Only the booted system still has the affected ImageMagick.
IM = [("imagemagick", "7.1.2-35", "unaffected")]
tracker("NIXPKGS-2026-3041", "watch", "frontline", "imagemagick", ["imagemagick"],
        installed=[row("7.1.2-32", "affected", roots=BOOTED), row("7.1.2-35", "unaffected", roots=CURRENT)],
        fix=fix(IM, [("imagemagick", "7.1.2-36", "unaffected")]), releases=releases(IM, IM),
        users=["nautilus"], version_users={"imagemagick 7.1.2-32": ["nautilus"], "imagemagick 7.1.2-35": ["nautilus"]},
        found=day("2026-10-15"))

# Ignored by the owner of the machine, with a reason (ignore.json).
ign = tracker("NIXPKGS-2026-3072", "watch", "frontline", "cups", ["cups"],
              installed=[row("2.4.19", "affected")],
              fix=fix([("cups", "2.4.19", "affected")], [("cups", "2.4.20", "unaffected")]),
              releases=releases([("cups", "2.4.19", "affected")], [("cups", "2.4.19", "affected")]),
              users=["cups"], version_users={"cups 2.4.19": ["cups"]}, found=day("2026-10-16"))

# The insecure marks of nixpkgs (real marks of nixos-26.05.15358).
finding("I:olm:3.2.16", "watch", "insecure", "olm", source="nixpkgs-insecure",
        installed=[row("3.2.16", "affected")], confidence="nixpkgs-mark",
        users=["nheko"], version_users={"olm 3.2.16": ["nheko"]}, found=day("2026-06-02"))
finding("I:python:2.7.18.12", "watch", "insecure", "python", source="nixpkgs-insecure",
        installed=[row("2.7.18.12", "affected")], confidence="nixpkgs-mark", found=day("2026-06-02"))

# ── Low ──────────────────────────────────────────────────────────────────
tracker("NIXPKGS-2026-3056", "info", "other", "util-linux", ["util-linux"],
        installed=[row("2.42.3", "affected", roots=BOOTED), row("2.42.4", "affected", roots=CURRENT)],
        users="system-wide", version_users={"util-linux 2.42.3": "system-wide", "util-linux 2.42.4": "system-wide"},
        found=day("2026-10-15"), **same_everywhere(("util-linux", "2.42.4", "affected")))

tracker("NIXPKGS-2026-3533", "info", "other", "poppler-glib", ["poppler"],
        installed=[row("26.06.0", "affected", roots=BOOTED), row("26.11.0", "affected", roots=CURRENT)],
        users=["evince", "libreoffice", "papers"],
        version_users={"poppler-glib 26.06.0": ["evince", "libreoffice", "papers"],
                       "poppler-glib 26.11.0": ["evince", "libreoffice", "papers"]},
        found=day("2026-11-19"), **same_everywhere(("poppler", "26.11.0", "affected")))

# The tracker names no versions for these two: not confirmed either way.
tracker("NIXPKGS-2026-3134", "info", "other", "gimp", ["gimp"], verdicts={"CVE-2026-112257": "unknown"},
        installed=[row("3.0.8", "unknown")], confidence="version-unknown",
        fix=fix([("gimp", "3.0.8", "unknown")], [("gimp", "3.2.8", "unknown")]),
        releases=releases([("gimp", "3.0.8", "unknown")], [("gimp", "3.0.8", "unknown")]),
        users=["gimp"], version_users={"gimp 3.0.8": ["gimp"]}, found=day("2026-10-22"))
tracker("NIXPKGS-2026-2932", "info", "other", "m17n-lib", ["m17n_lib"], verdicts={"CVE-2026-107169": "unknown"},
        installed=[row("1.8.6", "unknown")], confidence="version-unknown",
        users=["ibus"], version_users={"m17n-lib 1.8.6": ["ibus"]},
        found=day("2026-10-08"), **same_everywhere(("m17n_lib", "1.8.6", "unknown")))

# Wireshark 4.6.9 comes from the lock's stable pin; the release 3 days old
# already holds 4.6.10, the fix: the pin advice names it (pins.rs).
WS = [("wireshark", "4.6.10", "unaffected")]
tracker("NIXPKGS-2026-3598", "info", "other", "wireshark-qt", ["wireshark"],
        installed=[row("4.6.9", "affected")], fix=fix(WS, WS), releases=releases(WS, WS),
        users=["wireshark"], version_users={"wireshark-qt 4.6.9": ["wireshark"]},
        found=day("2026-11-21"),
        pins={"lock_newer": False, "labels": {
            "stable": {"release": STABLE_PIN, "rows": [["wireshark", "4.6.9", "affected"]]}}})

# Made up: a name match against the NVD, not confirmed by a person.
finding("V:CVE-2099-0401:gnome-text-editor", "info", "name-match", "gnome-text-editor", source="name-match",
        installed=[row("50.1", "unknown")], cves=[cve("CVE-2099-0401", verdict="unknown",
                                                     nvd_says=["gnome-text-editor before 50.0"])],
        confidence="name-match", users=["gnome-text-editor"], version_users={"gnome-text-editor 50.1": ["gnome-text-editor"]},
        found=day("2026-11-28"))

# ── Closed ───────────────────────────────────────────────────────────────
# Both affected the system published 2026-08-26 and left with the update on
# 2026-10-28 (flatpak 1.16.6 -> 1.18.4, openssl 3.6.3 -> 3.6.5).
GONE = "no longer found (package updated or removed)"
tracker("NIXPKGS-2026-2727", "watch", "frontline", "flatpak", ["flatpak"], state="resolved",
        verdicts={"CVE-2026-96276": "unknown", "CVE-2026-96275": "unknown"},
        installed=[row("1.16.6", "affected")], users=["flatpak"], version_users={"flatpak 1.16.6": ["flatpak"]},
        found=day("2026-09-24"), resolved_at=day("2026-10-28"),
        events=[{"at": day("2026-09-24"), "text": "found, level: medium"}, {"at": day("2026-10-28"), "text": GONE}])
tracker("NIXPKGS-2026-2824", "watch", "frontline", "openssl", ["openssl"], state="resolved",
        installed=[row("3.6.3", "affected")], users="system-wide", version_users={"openssl 3.6.3": "system-wide"},
        found=day("2026-09-30"), resolved_at=day("2026-10-28"),
        events=[{"at": day("2026-09-30"), "text": "found, level: medium"}, {"at": day("2026-10-28"), "text": GONE}])

os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "findings.json"), "w", encoding="utf-8") as f:
    json.dump({"next_id": next_id[0], "findings": findings}, f)
with open(os.path.join(OUT, "ignore.json"), "w", encoding="utf-8") as f:
    json.dump({ign["id"]: {"key": ign["key"], "level": ign["level"],
                           "reason": "printing is turned off on this machine", "at": day("2026-10-17")}}, f)
src = {}
for name, detail in [("system", "packages: 2011, kernel: 6.18.57 (booted), 6.18.63 (current)"),
                     ("nixpkgs tracker", "issues: 1300, complete since 2026-08-14, pages requested: 3"),
                     ("wording check", "texts judged: 512, asked today: 3"),
                     ("KEV", "released 2026-11-27, entries: 1808"),
                     ("name match (NVD)", "last run 2026-11-28, name matches: 91"),
                     ("EPSS", "scores from 2026-11-29"),
                     ("channel index", f"stable: {STABLE}, unstable: {UNSTABLE}"),
                     ("kernel", "KEV entries about the kernel: 32"),
                     ("delayed releases", f"lag: 3 days, stable: {STABLE_LAG}, unstable: none old enough yet"),
                     ("pinned releases", f"stable: {STABLE_PIN}")]:
    src[name] = {"ok": True, "at": CHECKED, "detail": detail, "error": "", "fails": 0, "ok_at": CHECKED}
# One source that could not be read this time, and no settings to blame.
src["CVE records"] = {"ok": False, "at": CHECKED, "detail": "records kept: 388", "fails": 1,
                      "error": "the server did not answer, the records read before are used", "ok_at": day("2026-11-28")}
status = {"installed_at": day("2026-06-02"), "last_attempt": CHECKED, "last_success": day("2026-11-28"),
          "finished": CHECKED, "schema": 1, "sources": src,
          "notes": {"attrs": [3610, 198], "kernel_legacy": 0, "name_match_dropped": 0},
          "kernel": {"booted": "6.18.57", "current": "6.18.63"},
          "pins": {"stable": {"channel": "nixos-26.05", "rev": "b349185bb79c", "date": "2026-11-16"}},
          "releases": {"stable": {"channel": "nixos-26.05", "newest": STABLE, "days": 3, "lagged": STABLE_LAG,
                                  "pinned": STABLE_PIN},
                       "unstable": {"channel": "nixos-unstable", "newest": UNSTABLE}}}
with open(os.path.join(OUT, "status.json"), "w", encoding="utf-8") as f:
    json.dump(status, f)
print(f"{len(findings)} findings written to {OUT}")
