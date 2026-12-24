# Panel security mitigation and residual risk — pre-final SFTPGo/whole-image scan

Verified old production Panel `cbf34ec2095...` and source-only candidate `128ea68d959...` have exactly identical Trivy findings (all package/version/CVE/severity occurrences, 0 introduced or removed; 1 critical, 108 high, 332 medium, 810 low, 24 unknown; zero secret findings). The training feature changes introduced no dependency vulnerability findings. Both raw full-image reports remain available.

## Remediated targeted risks

- Gateway final immutable NAS image `0434e8d1bdaf851d60065cb263b0a204724e22215b0b5a63473b8e80554886e5`: complete image scan 12 Go packages, **0 vulnerabilities, 0 secrets**; exact patched executable and real mTLS/Redis signed Linux worker E2E.
- Debian: eight officially signed, checksum-pinned `.deb` archives. Upgrade six installed packages and add exactly OpenSSH Common + standalone sysusers (no systemd, homed, sshd), no removal, no network build. Stable glibc/libzstd/shadow security updates removed 5 high-severity package occurrences. Backports OpenSSH 10.6p2 exactly installed at sole `/usr/bin/ssh`, `ssh -V` and source-package changelog match. Actual strict client, recursive SSH submodule and LFS transfer 9216 bytes pass.
- Python: official setuptools84.1.0 exact PyPI SHA, actual vendor jaraco_context6.1.0 and wheel0.46.3, no old vulnerable metadata, pip integrity and signed-plugin/migration smoke pass. Installed Python filesystem scan finds **0 high/critical** (5 medium, 1 low), compared to old 2 high, 6 medium, 2 low. Full final image scan required.
- SFTPGo same-version targeted Go rebuild still pending. Do not activate or describe final counts before exact executable + functional test + final full image scan.

## Raw scanner interpretation (keep unfiltered findings)

Actual patched Debian filesystem scanner reports **2 critical, 94 high** instead of 1 critical, 93 high. This numerical increase is not a new exploitable critical regression: Trivy maps the Debian source package vulnerabilities onto both OpenSSH binary package splits (installed `openssh-client` and newly required `openssh-common`), and does not recognize the signed backports release fix. Raw 2 critical copies of CVE-2026-60002 and 10 high copies of 5 OpenSSH CVEs still appear. Official OpenSSH 10.4/10.6 releases and exact Debian 10.6p2 package changelog confirm fixes; actual executable provenance and versions verified. The new high CVE-2026-16742 is mapped onto `systemd-standalone-sysusers`, but affects the absent systemd-homed daemon. The new package contains only systemd-sysusers helper, not homed or systemd init. Do not mislabel that as a new active vulnerability. Never delete/suppress the raw scan results.

Vendor references:
- https://security-tracker.debian.org/tracker/CVE-2026-60002 and https://www.openssh.org/releasenotes.html#10.4p1
- https://security-tracker.debian.org/tracker/CVE-2026-106553 , https://security-tracker.debian.org/tracker/CVE-2026-106555 , https://security-tracker.debian.org/tracker/CVE-2026-106583
- https://security-tracker.debian.org/tracker/CVE-2026-59999 , https://security-tracker.debian.org/tracker/CVE-2026-60000
- https://security-tracker.debian.org/tracker/CVE-2026-16742 (homed-specific)
- https://security-tracker.debian.org/tracker/CVE-2026-136270 , https://security-tracker.debian.org/tracker/CVE-2026-124851 , https://security-tracker.debian.org/tracker/CVE-2026-150246 (stable fixes applied)

After the above corrections, **83 inherited high package occurrences (30 distinct CVEs)** remain in Debian runtime packages, no stable fixed version in this scanner DB. Some source packages are duplicated into several shared-library binaries. Largest groups include util-linux families, sqlite, expat, git/git-man, curl/libcurl, Kerberos and Git LFS. These are not all proven reachable but not all non-applicable either; do not claim vulnerability-free. Especially Tenon uses Git operations, recursive submodules and Git LFS, so repository-controlled data is a realistic surface. The official stable Git/LFS versions are still vulnerable to several issues. Upstream Git and Git LFS releases fix some, but a broad unstable distribution upgrade would introduce unrelated dependencies and break compatibility; targeted separately reviewed upstream build/backport can be planned.

Examples:
- https://security-tracker.debian.org/tracker/CVE-2026-111760 (recursive clone of malicious non-forge repo; official advice avoid untrusted sources). Existing Debian trixie/backports 2.53.0 also below upstream fixed 2.53.1.
- https://security-tracker.debian.org/tracker/CVE-2026-105803 and https://security-tracker.debian.org/tracker/CVE-2026-69260 (Git LFS 3.8.1 fixes, installed Debian trixie3.6.1 vulnerable).
- https://security-tracker.debian.org/tracker/CVE-2026-105437 (Git textual merge heap overflow; official workaround fixed conflict-marker-size in per-repo info/attributes or disable untrusted server-side merge checks; Tenon-specific mitigation not newly automated without user approval).

## Operational decision before deployment

Do not publish/open new public access or widen current egress permissions. Continue existing strict SSH known-host checks, explicit repository/project RBAC, no wildcards, least-privileged guarded storage and user-scoped Guard. Limit source imports, recursive submodule fetch, unknown LFS configs and untrusted merges to already-known trusted repositories/verified hosts until fixed Git/LFS packages are deployed. Do not rely only on host allowlist to prove repository contents safe. Monitor official Debian trackers, apply future stable security updates in a separate vetted dependency release. The user should explicitly choose whether to accept the narrower inherited residual risks (not newly introduced) while keeping these mitigations, or defer the combined release and remediate additional upstream dependencies. No hidden permission or feature change, no unsupported claim that the software is fully clean. Final whole-image scan and actual regression must be reported before requesting that choice.
