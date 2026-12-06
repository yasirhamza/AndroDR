# AndroDR

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Android](https://img.shields.io/badge/Android-8.0%2B-green.svg)](https://developer.android.com)

Open-source Android security scanner and endpoint detection (EDR). Detects spyware, stalkerware, and malware entirely on-device — no cloud, no accounts, no tracking.

## Who it's for

- **DV survivors** — check if a partner installed monitoring software
- **Journalists and activists** — detect state-sponsored spyware (Pegasus, Predator, Graphite)
- **IT security teams** — lightweight device health checks without commercial MDM
- **Privacy-conscious users** — verify your phone hasn't been compromised

## What it detects

- **Known malware** — package names, signing certificates, and APK file hashes matched against threat intelligence databases
- **Stalkerware** — commercial surveillance apps (TheTruthSpy, mSpy, FlexiSPY, and similar)
- **Mercenary spyware** — Pegasus (NSO), Predator (Intellexa), Graphite (Paragon), NoviSpy, ResidentBat
- **Impersonators** — apps signed with known-malicious certificates, apps posing as well-known brands, and apps disguised with system-like names
- **Sideloaded apps** — apps that didn't arrive through a store the device actually trusts
- **Surveillance permission combinations** — e.g. accessibility + SMS + microphone
- **Accessibility, notification-listener and Device Admin abuse** — apps misusing privileged services for monitoring
- **Device posture** — screen lock, USB debugging, bootloader state, security patch level
- **Unpatched CVEs** — checks against the CISA Known Exploited Vulnerabilities catalog
- **DNS command-and-control** — flags and blocks lookups of known malicious domains and names the app that made each one (optional local VPN monitor)
- **Spyware file artifacts** — filesystem checks for known spyware remnants
- **Stale threat intelligence** — warns if intel updates stop arriving or fail signature verification

## Privacy scan

Finds tracking SDKs built into installed apps (advertising, profiling, location, fingerprinting) and proxyware SDKs that can route strangers' internet traffic through your connection. You choose which kinds of tracking you refuse; AndroDR lists the apps that cross that line. Runs entirely on-device.

## Investigation tools

- **Forensic timeline** — installs, permission grants, findings and privacy results in order; searchable and exportable
- **Lasting alerts** — serious findings stay open until you review and close them
- **Reports** — export as text or STIX 2.1 (for MVT, MISP and SIEM workflows)
- **Evidence import** — scan a user-provided Android bug report (`.zip`) or an Advanced Protection intrusion log for spyware indicators

## How it works

Detection logic is expressed as [SIGMA](https://github.com/SigmaHQ/sigma)-compatible YAML rules evaluated against telemetry emitted by the scanner. Rules are reviewable as data — not hidden in compiled code.

Rules and indicator data (malicious package names, certificate hashes, C2 domains, APK hashes) live in the external [`android-sigma-rules`](https://github.com/android-sigma-rules/rules) repository. The app refreshes them every 12 hours, so new detections reach users without an app update. A copy bundled in the APK covers first launch and offline use.

### Signed threat intelligence

Since 1.0, every intel release is signed offline with the maintainer's hardware security keys (OpenSSH SSHSIG, FIDO2 `sk-ssh-ed25519`, a primary and a backup key, both baked into the app). The app accepts rules and indicator data from the default repository only when they match a signed release index, and refuses unsigned, altered or rolled-back releases. If updates stop arriving or fail verification, the app raises a finding instead of quietly going stale. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) §4.3.

## Architecture

```
app/src/main/java/com/androdr/
├── scanner/   Telemetry emitters (apps, device, bug report, intrusion log)
├── sigma/     SIGMA rule engine
├── ioc/       IOC resolver + feed ingesters + intel refresh
├── integrity/ Signed-release verification (SSHSIG) + rollback floor
├── privacy/   Privacy scan (tracker and proxyware SDK detection)
├── data/      Room database + models
├── reporting/ Reports + STIX2 export + timeline
├── network/   Local DNS VPN monitor
└── ui/        Jetpack Compose screens
```

**Key design principles:**
- Detection logic in YAML rules, not Kotlin code
- Rules and IOC data in the external rules repo, signed and updated without app releases
- All processing on-device — no backend, no accounts, no telemetry
- Privacy by design — auto-prune, no cloud backup, user-initiated sharing only

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full architecture reference.

## Building

```bash
# Prerequisites: JDK 21, Android SDK (compile SDK 36)
# No API keys required.

./gradlew assembleDebug        # Build debug APK
./gradlew testDebugUnitTest    # Run unit tests
./gradlew lintDebug detekt     # Lint + SAST
./gradlew installDebug         # Install on device/emulator
./gradlew bundleRelease        # Build release AAB
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full development workflow (submodules, smoke test, PR process).

## Download

**Google Play (open testing):** https://play.google.com/apps/testing/com.androdr — join as a tester and install/update from the Play Store like any app.

Latest release APK (current: 1.0.0): https://github.com/yasirhamza/AndroDR/releases/latest

Mirror (for regions where GitHub downloads are throttled): https://androdr.yasirhamza.workers.dev

## Privacy

All scanning and analysis happens entirely on your device — no user data is sent to the developer or any third party. The only network traffic is fetching public threat-intelligence feeds and, if you enable the optional DNS monitor, ordinary DNS resolution. See the [privacy policy](https://androdr.yasirhamza.workers.dev/privacy).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add detection rules (manual or AI-assisted), contribute IOC data, report false positives, and set up the development environment.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
