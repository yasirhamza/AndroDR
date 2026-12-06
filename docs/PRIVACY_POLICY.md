# AndroDR Privacy Policy

_Last updated: 2026-12-06_

## Our Philosophy

AndroDR is an open-source security tool built on a simple principle: **your data stays on your device**. The entire source code is publicly auditable — you don't have to trust our words, you can read the code.

We believe security tools should give users full visibility and control, not create new surveillance risks. AndroDR collects no accounts, no analytics, no telemetry, and phones home to no servers. Everything it does happens on your device, under your control.

---

## What AndroDR Does

AndroDR scans your device for security threats:
- Checks installed apps against known malware and stalkerware databases
- Matches app signing certificates against known malicious certificate hashes
- Detects apps with dangerous permission combinations
- Identifies sideloaded apps from untrusted sources
- Detects accessibility service, notification-listener and device admin abuse
- Detects apps impersonating well-known brands or system components
- Optionally monitors DNS queries for connections to known command-and-control servers (**optional** DNS monitoring — you must explicitly enable the local VPN)
- Audits device security settings (screen lock, bootloader, debug mode, patch level)
- Runs a privacy scan when you ask for one: it lists the known tracker SDKs (from the Exodus Privacy tracker list) found in each app's code and, if the optional DNS monitor has been on, the tracker domains each app looked up (see "Privacy Scan")
- Analyzes Android bug reports and Advanced Protection intrusion logs for spyware indicators (user-initiated only)
- Accepts detection-rule and threat-list updates only when they are signed by the maintainer's keys, and warns you if updates stop arriving or fail verification
- Evaluates detection rules expressed as auditable YAML — detection logic is not hidden inside compiled code
- Imports and exports STIX2-compatible indicators for interoperability with other forensic tools

---

## Data That Stays On Your Device

All scan data is stored locally in an on-device database. **None of it is ever transmitted to us or any third party.**

| Data | Purpose | Storage |
|------|---------|---------|
| Installed app list (names, permissions, signing certs) | Scanned for threat detection | On-device Room database |
| DNS queries (domain names, timestamps, and the app that made each lookup when Android reports it) | Checked against domain blocklist | On-device Room database |
| Device security flags | Posture assessment | On-device Room database |
| Scan results and history | Track security state over time | On-device Room database |
| Security reports | User-initiated export only | Device storage, shared via Android share sheet |
| Forensic timeline events (e.g., device admin grants; app open/close events if Usage Access is granted) | Displayed in the timeline screen; included in exported reports; auto-deleted after 30 days (except the privacy scan's own Timeline entries, which are kept with its results and never exported; see "Privacy Scan") | On-device Room database |
| Privacy scan results (trackers found in each app's code, the matching code packages, the tracker domains each app looked up with counts and times) | Displayed on the privacy screen and as the privacy scan's entries in the Timeline; never included in exported reports or Timeline exports; kept until the next privacy scan replaces them or you choose "Delete privacy results" (see "Privacy Scan") | On-device Room database |
| Bug report analysis findings | Displayed with scan results; original bug report ZIP is discarded after analysis | On-device Room database |

**We cannot see your scan results.** There is no cloud backend, no remote dashboard, no server-side processing. Cloud backup is disabled (`android:allowBackup="false"`) — your scan data is never uploaded to Google's backup service.

---

## Permissions and Why We Need Them

| Permission | Why it's needed |
|-----------|----------------|
| `QUERY_ALL_PACKAGES` | To scan all installed apps for malware indicators. A security scanner cannot detect threats in apps it cannot see. Without this permission, Android limits package visibility and malware could hide from detection. |
| `INTERNET` | To fetch publicly available threat intelligence feeds (IOC lists). No user data is sent. |
| `FOREGROUND_SERVICE` | To run the DNS monitoring VPN service while the app is in the background. |
| `ACCESS_NETWORK_STATE` | To check network connectivity before fetching IOC feed updates. |
| `READ_LOGS` | To capture AndroDR's own process log for inclusion in user-initiated security reports. This permission reads only the app's own log output (`logcat --pid`), not system-wide logs. It is used exclusively when you manually export a report. |
| `MANAGE_EXTERNAL_STORAGE` | To scan external storage for known spyware file artifacts. On Android 11+, scoped storage prevents apps from checking arbitrary file paths without this permission. AndroDR checks a small set of known artifact paths documented in forensic research — it does not browse or index your files. |
| `PACKAGE_USAGE_STATS` | **Optional.** Adds app open/close events for user-installed apps to the forensic timeline (useful for spotting surveillance apps activating at unusual times). This special permission must be granted manually via Settings → Special access → Usage access; if you don't grant it, the timeline simply omits usage events. If granted, a privacy scan also uses it to tell whether an app's tracker lookups happened while the app was in the background. Usage events stay on-device and are auto-deleted after 30 days; a privacy scan keeps only its background counts, with its other results (see "Privacy Scan"). |
| `USE_BIOMETRIC` | Lets Android show its own screen-lock confirmation (PIN, pattern, password) before you close alerts or delete audited data (Android 11+). AndroDR never sees your credential. |
| `FOREGROUND_SERVICE_SPECIAL_USE` | Android 14+ requires declaring a foreground service type; the DNS monitor's long-running on-device tunnel uses the `specialUse` type because it fits no predefined category. |

---

## Network Requests AndroDR Makes

AndroDR fetches publicly available threat intelligence feeds to keep its detection databases current. These requests contain **no user data, no device identifiers, and no information about your installed apps**.

| Feed | Source | What's fetched | Requests per update |
|------|--------|---------------|-------------------|
| Stalkerware indicators | AssoEchap/stalkerware-indicators (GitHub) | Known stalkerware package names | 1 HTTP GET |
| Mercenary spyware domain IOCs | mvt-project/mvt-indicators (GitHub); the campaign files it lists are fetched from mvt-project/mvt-indicators, AmnestyTech/investigations or AssoEchap/stalkerware-indicators (GitHub) | Known spyware C2 domains from multiple campaigns (Pegasus, Predator, RCS Lab, etc.) | 1 index fetch + 1 per campaign (~10-20 requests) |
| Known app database (UAD) | Universal Android Debloater (GitHub) | Legitimate app lists for false positive reduction | 1 HTTP GET |
| Known app database (Plexus) | Plexus (techlore.tech) | App compatibility data | ~19 paginated requests |
| Malicious-domain blocklist | HaGeZi Threat Intelligence Feed (GitHub, hagezi/dns-blocklists) | Domain blocklist used by the optional DNS monitor | 1 HTTP GET |
| Stalkerware cert-hash indicators | AssoEchap/stalkerware-indicators (GitHub) | Cert hashes of known stalkerware signers | 1 HTTP GET |
| Signed release index | android-sigma-rules/rules (GitHub) | `release.json` and its signature `release.json.sig`. The app checks the signature against the maintainer's public keys built into the app and refuses an older release than one it has already accepted. Rules and IOC data from this repo are used only if they match this signed index. | 2 HTTP GETs per check (reused for 10 minutes) |
| SIGMA detection rules | android-sigma-rules/rules (GitHub) | SHA-256 integrity manifest (`rules.sha256`), then one GET per rule YAML file it lists. The manifest is used only if it matches the signed release index, and each rule only if it matches the manifest. If the release cannot be verified, the app keeps the rules it already has. | 1 manifest + 1 per rule |
| Centralized IOC data | android-sigma-rules/rules (GitHub) | Package names, C2 domains, signing-cert hashes, APK hashes, known-good app lists, OEM package prefixes, brand names and domains, campaign data, and the Exodus Privacy tracker list used by the privacy scan, from the repo's `ioc-data/` directory. Each file is used only if it matches the SHA-256 integrity manifest (`ioc-data.sha256`), and that manifest is used only if it matches the signed release index. | 10 HTTP GETs + 1 for the integrity manifest |
| CISA Known Exploited Vulnerabilities catalog | cisa.gov | Catalog of actively exploited CVEs, used by the patch-level audit | 1 HTTP GET per refresh |
| Android vulnerability database (OSV) | osv-vulnerabilities.storage.googleapis.com | Android CVE metadata used by the patch-level audit | 1 HTTP GET per refresh |
| **Optional:** custom rule URLs | URLs you configure in Settings → Custom Rule Sources | Rule list (`rules.txt`), the SHA-256 manifest (`rules.sha256`) if the source provides one, then one GET per rule. These sources are not signed. Disabled by default; only fetched if you add a URL. | 2 manifests + 1 per rule, per configured URL |

All requests are unauthenticated public HTTP GET requests. No API keys, no authentication tokens, no cookies, and no tracking headers are sent. You can verify this in the source code at `app/src/main/java/com/androdr/ioc/feeds/`, `app/src/main/java/com/androdr/ioc/`, `app/src/main/java/com/androdr/sigma/SigmaRuleFeed.kt`, `app/src/main/java/com/androdr/integrity/` and `app/src/main/java/com/androdr/data/repo/CveRepository.kt`.

The app does **not** query the MalwareBazaar API directly (that endpoint requires an authentication key, which the app deliberately does not ship). MalwareBazaar-derived APK hashes reach the app through the "Centralized IOC data" feed above, after review in the public rules repository. The same applies to ThreatFox: the app no longer contacts abuse.ch ThreatFox directly, and ThreatFox indicators reach it through the "Centralized IOC data" feed.

All ingesters run inside a dispatcher that deduplicates indicators across feeds before writing to the on-device database. Each feed is independently auditable in `app/src/main/java/com/androdr/ioc/feeds/`.

---

## DNS Monitoring

AndroDR's DNS monitor uses a local VPN to intercept DNS queries **on your device only**. This is how it detects connections to known malicious domains.

- Intercepted DNS queries are checked against the on-device blocklist. Blocked domains receive a local NXDOMAIN answer and the query is **never sent anywhere**
- Allowed queries are forwarded to your device's own configured DNS resolvers — the same servers Android itself uses (app versions 0.9.0.615 and later; earlier versions forwarded to Google Public DNS, 8.8.8.8) — over standard DNS (UDP port 53) and the answers are returned to your apps. This is the same unencrypted DNS protocol Android uses by default when Private DNS is off: your resolver sees the domain names your apps look up, exactly as it would without AndroDR. AndroDR attaches no device identifiers or app information to these queries
- **If you use Private DNS (DNS-over-TLS):** while the monitor is on, queries are sent in plaintext (UDP port 53) to your network's configured resolvers instead of encrypted to your Private DNS server. If you need strict Private DNS transport for every query, leave the DNS monitor off
- DNS event logs are stored on-device only and automatically deleted after 30 days (tracker domains a privacy scan recorded from them are kept with the privacy scan's results; see "Privacy Scan")
- The VPN routes only the DNS server address — it does not route, inspect, or modify your web traffic, app data, or any non-DNS network activity
- You can enable or disable DNS monitoring at any time

---

## Privacy Scan

The privacy scan runs only when you start it from the privacy screen. It looks for known tracker SDKs, from the Exodus Privacy tracker list, in each installed app's code and, if the optional DNS monitor has been on, in the domains each app looked up. It is a report for you; it never raises alerts and never changes the device's security verdict.

- **What it stores:** for each app, the trackers found; the list signatures that matched; the app's code packages that matched them (at most 200 names per app and tracker, with the full count); and the tracker domains the app looked up, with the number of lookups, the number of days, how many happened while the app was in the background (only if you granted Usage Access), and the first and last lookup. It also keeps each app's list of code package names, so an app that has not changed need not be read again. In the Timeline, a privacy scan adds one entry for the scan and one for each user-installed app in whose code a tracker was found; these entries are information only and never count as alerts or toward the device's verdict.
- **How long it is kept:** until the next privacy scan replaces it, or until you choose **Delete privacy results** on the privacy screen; the scan's Timeline entries go with it. Clearing History does not remove them. Privacy scan results are not covered by the 30-day automatic deletion of DNS event logs. The DNS event log itself is still deleted after 30 days, even when a privacy scan has recorded tracker domains from it.
- **Where it goes:** nowhere. Privacy scan results and their Timeline entries are stored only on your device, are never part of an exported report or a Timeline export (CSV, text or STIX), and never leave the device.
- When you open the details of a tracker, AndroDR can show the most recent lookups of one of its domains, read from the DNS event log at that moment. Those lookups are part of the DNS event log and are deleted with it.

---

## Bug Report Analysis

AndroDR can analyze Android bug report files (`.zip`) that you manually provide. This feature:

- Reads the bug report ZIP file you select — which may contain sensitive system logs, process lists, and device state
- Scans for spyware indicators: C2 beacon patterns, suspicious process names, base64 exfiltration blobs, abnormal wakelocks, and crash patterns
- Processes everything **entirely on-device** — no part of the bug report is transmitted anywhere
- Does not retain the original bug report file — only the analysis findings are stored in scan results

AndroDR retains only the analysis findings — flagged app names, indicator matches, detected patterns — in the scan result. The original bug report ZIP is not stored on-device after analysis completes.

Bug report files are among the most sensitive files on an Android device. AndroDR reads them only when you explicitly choose to analyze one.

---

## Intrusion Log Imports

If you choose to import an Android Advanced Protection intrusion log export,
AndroDR analyzes it entirely on your device. The imported ZIP is read once
and never stored; parsed events are kept in the app's local database for at
most 30 days from the import (or until you import a newer export, which
replaces them) and are never transmitted anywhere.

---

## What Exported Reports Contain

When you export a security report, it includes:

- **Device information:** manufacturer, model, Android version, API level, security patch date
- **Scan results:** flagged apps with package names, risk levels, and reasons
- **DNS lookups:** the DNS queries the scan checked, with domain names, timestamps, the app that made each lookup (when known), and blocked/allowed status
- **Scan telemetry** (unless you choose "Findings only" when exporting): the records the scan collected, such as each installed app's package name, permissions and signing-certificate hash, and the device security settings it checked
- **Application log:** up to 500 lines of AndroDR's own process log (not system-wide logs)

Exported reports and Timeline exports never contain privacy scan results or the privacy scan's Timeline entries.

Reports are generated only when you tap the export button. You choose who to share them with via the Android share sheet. **We never see your reports.**

---

## What We Do NOT Collect

- No personal information (name, email, phone number)
- No device identifiers (IMEI, serial number, advertising ID)
- No location data
- No browsing history (DNS lookups made while the optional monitor is enabled are processed as described in "DNS Monitoring" and stored only on your device)
- No message content
- No photos or files
- No usage analytics or telemetry
- No automatic crash reporting or analytics SDKs
- No data shared with third parties
- No advertising SDKs
- No cloud backup of app data

---

## Data Sharing

AndroDR shares data **only when you explicitly choose to**:

- **Report export:** You generate a security report and share it via the Android share sheet. You choose the recipient. We never see it. Review the "What Exported Reports Contain" section above to understand what is included.
- **No automatic sharing:** Nothing is sent anywhere without your explicit action.

---

## Data Retention and Deletion

- Scan history is stored on-device indefinitely until you clear it
- DNS event logs and forensic timeline events are automatically deleted after 30 days (privacy scan results are not: they are kept until the next privacy scan replaces them)
- Privacy scan results are kept until the next privacy scan replaces them, or until you choose "Delete privacy results" on the privacy screen
- Cloud backup is disabled — your data is not backed up to Google's servers
- Uninstalling AndroDR deletes all stored data from the device
- You can clear all app data at any time via Android Settings > Apps > AndroDR > Clear Data

---

## Open Source Transparency

AndroDR's source code is publicly available. Every detection heuristic, every network request, every data storage operation is visible in the code. This is intentional — security tools that operate as black boxes ask for trust they haven't earned.

- **Repository:** github.com/yasirhamza/AndroDR
- **Detection logic:** `app/src/main/java/com/androdr/scanner/`
- **Network requests:** `app/src/main/java/com/androdr/ioc/feeds/`
- **Data storage:** `app/src/main/java/com/androdr/data/`

If you find a privacy concern in the code, open an issue or contact us directly.

### Detection rules live in a separate, public repository

What the app looks for is not hidden inside compiled Kotlin. AndroDR's detection rules are authored as human-readable YAML in an independent public repository — [github.com/android-sigma-rules/rules](https://github.com/android-sigma-rules/rules) — and bundled into the app at build time via a pinned git submodule. The rule schema (`validation/rule-schema.json`) is published alongside the rules. This decoupling has two privacy consequences:

- **You can read every rule before installing.** Each rule names the indicator (package name, signing-cert hash, DNS domain, permission combination, etc.), the threat it models, and the public source it was derived from. No detection exists only inside the binary.
- **Rule changes are reviewable independently of the app.** New detections land in the rules repo through a public six-gate validation pipeline (schema check, decision-manifest structure, indicator verification against the source intelligence, semantic deduplication, dry-run evaluation against test fixtures, and an independent review pass). You can audit the diff between any two rule-bundle versions without disassembling the APK.

The threat-intelligence feeds AndroDR ingests at runtime are listed in the "Network Requests" section above. The rules that decide what those indicators *mean* live in the rules repo. Both are public; neither is part of the compiled app's hidden state. Advanced users can also configure additional rule sources in Settings; those URLs are fetched in the same way as the default repo and are listed in the Network Requests table above.

---

## Google Play Data Safety Alignment

For Google Play's Data Safety section, AndroDR declares:

- **Data collected:** Installed app list (package names, permissions, signing certs — on-device only, never transmitted); device info (model, OS version, security patch level — included in user-initiated reports only); DNS query domain names and the app that made each lookup (only when the optional DNS VPN is enabled — on-device only, auto-deleted after 30 days, except the tracker domains a privacy scan records, which are kept with its results); app usage events (app open/close times for user-installed apps — only if you manually grant Usage Access; on-device only, auto-deleted after 30 days; a privacy scan keeps only background counts); privacy scan results (trackers found in installed apps' code and the tracker domains each app looked up — on-device only, never transmitted, kept until the next privacy scan or "Delete privacy results"); diagnostic info (app-own logcat — included in user-initiated reports only)
- **Data shared:** None — user-initiated report sharing is under user control and not considered "sharing with third parties"
- **Data encrypted in transit:** No user data is transmitted to the developer. Threat-intelligence downloads use HTTPS. When the optional DNS monitor is enabled, DNS queries are forwarded to your device's own configured DNS resolvers (app versions 0.9.0.615 and later; earlier versions forwarded to Google Public DNS, 8.8.8.8) over standard unencrypted DNS (UDP/53) — the same protocol Android uses by default when Private DNS is off (see "DNS Monitoring" above, including the Private DNS note)
- **Data encrypted at rest:** Yes — Room database is stored in the app's private directory on Android's encrypted file system (file-based encryption is standard on Android 10+; on Android 8–9 devices it depends on device configuration); cached reports reside in the app's private storage directory
- **Data deletion:** Users can clear all stored data at any time via Android Settings > Apps > AndroDR > Clear Data, or by uninstalling the app; DNS events are also automatically deleted after 30 days; privacy scan results are kept until the next privacy scan or until you choose "Delete privacy results" on the privacy screen
- **Optional data collection:** DNS query monitoring is entirely optional — the local VPN must be explicitly enabled by the user

---

## Children's Privacy

AndroDR does not knowingly collect any data from children under 13. The app does not collect data from anyone — it operates entirely on-device.

---

## International Users (GDPR / CCPA)

AndroDR processes no personal data on any server. All processing occurs on your device. As a result:

- **EU users (GDPR):** No personal data is collected or processed by the developer. Your rights under GDPR (access, rectification, erasure, portability) are fulfilled by the fact that all data resides on your device under your control. Uninstalling the app erases all data. The data controller for on-device data is you.
- **California users (CCPA):** AndroDR does not sell, share, or disclose personal information to any third party. There is no personal information to sell because none is collected.

---

## Governing Law

This privacy policy is governed by the laws of the jurisdiction in which the developer resides. Disputes related to this policy shall be resolved in the courts of that jurisdiction.

---

## Changes to This Policy

If this policy changes, the updated version will be published in the repository and the "last updated" date will be revised. Since AndroDR collects no data, meaningful policy changes are unlikely.

---

## Contact

For privacy questions or concerns:
- Email: yhamad.dev@gmail.com
- GitHub: github.com/yasirhamza/AndroDR/issues
