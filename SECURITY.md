# Security Policy

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Preferred: use GitHub's private vulnerability reporting —
**Security → Report a vulnerability** on this repository.

Alternatively, email **yhamad.dev@gmail.com** with:

- A description of the issue and its impact
- Steps to reproduce (a PoC APK, rule file, or DNS trace if relevant)
- Affected version (Settings → About in the app, or the release tag)

You can expect an acknowledgement within **72 hours**. Please allow up to
**90 days** for a coordinated fix before public disclosure; most fixes ship
much faster since releases are cut automatically from `main`.

## Supported versions

Only the **latest release** (Play Store and GitHub Releases) is supported;
currently the **1.0.0** line. Builds share the version name and differ by
build number (versionCode = commit count), tagged `v1.0.0-b<build>`; the
newest build is the supported one. Pre-1.0 (0.9.x) builds are not supported:
they do not verify signed intel releases (see below).

The app also pulls detection rules and threat intel on a 12-hour cycle, so
many detection-content fixes reach all installs without an app update.

## Signed intel

Since 1.0.0, rules and `ioc-data` from the default rules repository
(`android-sigma-rules/rules`) are used only if they match `release.json`,
an index signed offline by one of the maintainer's two hardware keys (public
keys in `app/src/main/java/com/androdr/integrity/ReleaseKeys.kt`). Unsigned,
tampered or older releases are refused and the app keeps its last verified
content; a refusal that persists raises finding androdr-114. Details:
[docs/supply-chain.md](docs/supply-chain.md#intel-signing-layer-7).

## Verifying release artifacts

Every GitHub release **from the July 2026 signed-release cutover (#252)
onward** ships a signed APK, a CycloneDX SBOM, and a SLSA
build-provenance attestation. See
[docs/supply-chain.md](docs/supply-chain.md) for verification commands.
The Play upload key is never stored in CI; GitHub releases are signed with
a dedicated CI release key.

## Scope notes

- The DNS-monitoring VPN is local-only; no traffic leaves the device for
  analysis. Reports of data exfiltration by the app itself are always in
  scope and taken seriously.
- Any way to make the app accept default-repo rules or `ioc-data` that do
  not match a validly signed, non-rolled-back `release.json`, or to suppress
  the androdr-114 finding while doing so, is in scope.
- Vulnerabilities in bundled detection *rules* (false negatives/positives)
  are welcome as regular issues unless exploitable.
