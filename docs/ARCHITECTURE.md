# AndroDR Architecture

> This is the canonical architecture reference for AndroDR. For how to contribute, see [CONTRIBUTING.md](../CONTRIBUTING.md). For user-facing guarantees, see [PRIVACY_POLICY.md](PRIVACY_POLICY.md). The README carries only a short sketch that links here.

## 1. Overview

AndroDR is an on-device Android security scanner and endpoint detection and response (EDR) app. It detects stalkerware, malware, mercenary spyware, sideloaded app risk, accessibility-service and device-admin abuse, DNS command-and-control traffic, and unpatched CVEs — entirely on the device, with no backend and no cloud dependency. Detection logic is expressed as SIGMA-style YAML rules that are evaluated against structured telemetry events emitted by scanner modules; the Kotlin rule engine is the evaluator, and the YAML files are the behavior. IOC (indicator of compromise) data lives in an external `android-sigma-rules` repository rather than being bundled in the APK, which means new indicators reach users within hours via a background refresh rather than weeks via an app-store release.

```
┌────────────────────────┐
│  Device                │
└─────────┬──────────────┘
          │ (packages, flags, DNS, bug reports)
          ▼
┌────────────────────────┐      ┌───────────────────────┐
│  Telemetry emitters    │      │  IOC resolver         │
│  scanner/, network/    │◄────▶│  ioc/ + ioc/feeds/    │
└─────────┬──────────────┘      └───────────────────────┘
          │ structured events
          ▼
┌────────────────────────┐
│  SIGMA rule engine     │
│  sigma/                │
└─────────┬──────────────┘
          │ findings
          ▼
┌────────────────────────┐      ┌───────────────────────┐
│  Data layer  (Room)    │─────▶│  UI  (Compose)        │
│  data/                 │      │  ui/                  │
└─────────┬──────────────┘      └───────────────────────┘
          │
          ▼
┌────────────────────────┐
│  Reports (+STIX2)      │
│  reporting/            │
└────────────────────────┘
```

### Reader's map

- **Chapter 2** — Design principles: non-negotiables that constrain every module.
- **Chapter 3** — Module map: the actual package tree.
- **Chapter 4** — Detection pipeline: end-to-end data flow from device state to a user-visible finding. **Read first if you want to understand how it all fits.**
- **Chapters 5–8** — Subsystem deep-dives (data layer with the telemetry store, alerts and the Timeline; reporting; DNS VPN; bug-report and intrusion-log import).
- **Chapter 9** — External AI rule-authoring pipeline (Claude Code skills under `.claude/`).
- **Chapter 10** — Test strategy.
- **Chapter 11** — Architecture decisions with the reasoning behind each one.
- **Chapter 12** — Privacy scan: the tracker-awareness feature that runs beside, not inside, the detection pipeline.
- **Glossary** — Telemetry-store vocabulary (fact, observation, snapshot and event records, and so on), at the end.

---

## 2. Design Principles

The following six principles are non-negotiables that constrain every module. A change that violates any one of them requires an explicit architecture decision (see Chapter 11) before it can be merged.

1. **Detection logic lives in YAML SIGMA rules, not in Kotlin code.** The Kotlin engine is the evaluator; rules are the behavior. Adding a new detection means adding a rule file. Consequence: rules are reviewable as data, portable, and updatable without an app release.

2. **IOC data lives in the external `android-sigma-rules` repository, not bundled in the APK.** Indicator lists refresh at runtime so new indicators reach users within hours, not weeks.

3. **Telemetry emitters are pure and stateless.** `scanner/` and `network/` modules produce structured events; they do NOT decide what counts as a finding — the rule engine does. This contract is statically enforced by `PureEmitterContractTest` (a build gate: no `Finding` construction or severity `.copy()` outside `SigmaRuleEvaluator`, and no severity-shaped field on any `toFieldMap()` emitter — [#136] B1/B2). The machine-readable schema remains tracked in [#137].

4. **All processing happens on the device.** No backend, no cloud, no accounts, no analytics SDK. Report sharing is user-initiated only, via the Android share sheet.

5. **Privacy by design.** Collect only what's needed; persist only what's needed; never transmit user data automatically; disable cloud backup (`android:allowBackup="false"`).

6. **SIGMA compatibility where practical.** The rule schema deliberately tracks SIGMA semantics so rules are readable by SIGMA-familiar reviewers and long-run portability stays feasible.

[#136]: https://github.com/yasirhamza/AndroDR/issues/136
[#137]: https://github.com/yasirhamza/AndroDR/issues/137

---

## 3. Module Map

Build targets (`app/build.gradle.kts`): `minSdk = 26`, `targetSdk = 36`, `compileSdk = 36`.

Current package tree under `app/src/main/java/com/androdr/`:

```
.
├── AndroDRApplication.kt
├── MainActivity.kt
├── data/
│   ├── db/          Room DAOs, AppDatabase, Migrations, Timeline SQL (TimelineQueries, TimelineFilter), one-time cleanups
│   ├── model/       Entities and typed telemetry (ScanResult, ScanFinding, Alert, TelemetryFact, ScanObservation, DnsEvent, FeedHealth, privacy entities, …)
│   ├── repo/        Repositories (ScanRepository, ScanWriteRepository, FindingsRepository, SettingsRepository, CveRepository), ScanLock, AlertIdentity, TimelineRowDeleter
│   └── store/       Telemetry store (§5.1): TelemetryStore, TelemetryReader, record codec + dictionaries, retention, storage preflight, AtomReader
├── di/              Hilt modules (App, Store, Integrity, Privacy, Security, bug-report module bindings, application scope)
├── integrity/       Signed intel releases (§4.3): SignedReleaseVerifier, SshSig, ReleaseKeys, ReleaseIndex, ReleaseFloorStore, ManifestVerifier, FailureRunTracker, IntegrityStatus
├── ioc/             IOC resolver, feed orchestration (IntelRefresher, IndicatorUpdater), feed_health, ioc-data resolvers (OEM prefixes, brand registry, trackers), STIX2 serialization, periodic update worker
│   └── feeds/       Feed-specific ingesters (stalkerware, MVT, HaGeZi, MalwareBazaar, Zimperium, UAD, Plexus)
├── network/         DnsVpnService (local DNS interception), UnderlyingDnsTracker (the device's own non-VPN resolvers), ConnectionOwnerResolver + DnsQueryAttribution (which app sent a query), BlocklistManager, DnsLogBuffer
├── privacy/         Privacy scan (Chapter 12): runner, ranking, dex/APK readers, DNS correlator, usage reader, evidence-details reader, Timeline rows; model/ is a leaf package of data types
├── reporting/       ReportFormatter, ReportExporter, stored-telemetry and alert sections, TimelineExporter, guidance text helpers
├── scanner/         Pure telemetry emitters (app, device, accessibility, app-ops, file artifacts, process, usage stats, receivers, device-admin-grant, install event), ScanOrchestrator, writer sessions (ChunkedScanWriter), import routing + preflight, the app-scoped import job (ImportController), StartupSweep
│   ├── bugreport/   Bug-report per-section modules and parsers
│   └── intrusionlog/ Intrusion log JSONL parser and security-log tag registry
├── sigma/           SIGMA rule engine: parser, evaluator, engine, correlation, rule feed, telemetry field maps, record builders (Live/BugReport/IntrusionLog), taxonomy contract
├── util/            Capped network reads, display- and report-safe text, app version
└── ui/              Jetpack Compose screens
    ├── apps/          Apps screen + ViewModel
    ├── bugreport/     Import screen (bug reports and intrusion logs), its progress card + ViewModel
    ├── common/        Shared composables (finding card, evidence sheet, export-mode dialog)
    ├── dashboard/     Dashboard screen, open-alerts card, privacy card + ViewModels
    ├── device/        Device audit screen + ViewModel
    ├── history/       Scan history + export
    ├── network/       DNS monitor screen + ViewModel
    ├── permissions/   Usage Access prompt
    ├── privacy/       Privacy scan screen, app sheet, threshold sheet, evidence details (Chapter 12)
    ├── security/      Device-credential confirmation and touch-filtered ProtectedButton (alert close, scan delete)
    ├── settings/      Settings (feed health, telemetry storage) + About
    ├── telemetry/     Telemetry browser: a scan's services, one service's records, one fact, subject history
    ├── theme/         Material theme tokens
    └── timeline/      Timeline screen + ViewModel (§5.6)
```

### Notes

The sole WorkManager worker (`IocUpdateWorker`) lives inside `ioc/`, not in a separate `worker/` package. Every 12 hours it runs `IntelRefresher.refreshAll()` (the same refresh the Dashboard's pre-scan refresh and the Settings "Update" button use), then the 30-day prunes and telemetry retention (§5.2). It is wired up via a Hilt module in `di/`.

STIX2 serialization (`StixBundle.kt`) lives directly in `ioc/`, not in a subdirectory. Settings uses it to export the device's package- and indicator-bearing Timeline rows as a STIX2 indicator bundle (§6.4).

Scanner modules under `scanner/` are pure: each emitter observes one aspect of device state (installed packages, accessibility services, app-ops grants, running processes, etc.) and produces structured telemetry events. No scanner module evaluates rules or makes pass/fail judgments. The rule engine in `sigma/` is the single place detection logic runs.

UI does not evaluate rules. ViewModels start work through entry points (`ScanOrchestrator`, `IntelRefresher`, `PrivacyScanRunner`) and observe repositories as `Flow`s. They do import model types from `sigma/` (`Finding`, `Evidence`) and a few entry points from `scanner/` and `ioc/`.

---

## 4. Detection pipeline

### 4.0 Introduction

This chapter traces a finding from raw device state to the user's screen. The pipeline has four stages with deliberately separated responsibilities. Telemetry emitters observe device state and produce structured records; they never decide what counts as suspicious. The SIGMA rule engine consumes those records and decides which rules match; it does not ingest indicators or produce display text independently of rules. The IOC resolver answers "is this value known-bad?" for the four supported indicator types; it never evaluates rules. Findings are the output of the evaluator — they carry rule identity, severity, matched-record context, and remediation text, but no logic.

Keeping these responsibilities separated means each concern can change independently: a new malware family can be detected by adding a YAML rule without touching Kotlin; an updated stalkerware cert hash reaches users within hours via IOC refresh rather than weeks via an app-store release; and UI text changes live in rule YAML, not in Compose composables.

---

### 4.1 Telemetry emitters (`scanner/`, `network/`, `scanner/bugreport/`, `scanner/intrusionlog/`)

A telemetry emitter is a pure function of device state: given the current state of one device subsystem (installed packages, running processes, accessibility grants, etc.), it returns a list of typed, structured records. Emitters perform no rule evaluation, no IOC lookups, and produce no display text. They are the eyes of the pipeline, not the brain.

**App-layer scanners**

- `AppScanner` — Enumerates every installed package via `PackageManager` and emits one `AppTelemetry` record per app. Fields include `packageName`, `appName`, `certHash` (SHA-256), `certHashSha1` (SHA-1), `apkHash` (SHA-256 of the APK file), `isSystemApp`, `isSideloaded`, `fromTrustedStore`, `installer`, `isKnownOemApp`, `permissions` (security-relevant: surveillance perms plus curated high-risk perms such as `SYSTEM_ALERT_WINDOW`, short-named — a frozen compat surface for shipped rules), `requestedPermissions` (every requested permission verbatim, fully-qualified — the all-facts field new rules should match with exact equals), `surveillancePermissionCount` (surveillance perms only), `hasAccessibilityService`, `hasDeviceAdmin`, `hasBootReceiver`, `knownAppCategory`, `servicePermissions`, `receiverPermissions`, `hasLauncherActivity`, `firstInstallTime`, `lastUpdateTime`, `embeddedComponentClasses` and `embeddedNativeLibs` (manifest-declared component classes and native libraries, #168), and `webapkScope` (a WebAPK's declared web scope, attacker-controlled and capped; null for other apps, #299). `installer` comes from `getInstallSourceInfo`; `fromTrustedStore` is true only when that installer is in the device-conditional trusted-installer set of `OemPrefixResolver` (§4.3), never inferred from a package-name prefix. Hashing runs in a bounded parallel pool (up to 16 concurrent workers) to keep wall time acceptable on devices with many installed packages.
- `AccessibilityAuditScanner` — Emits `AccessibilityTelemetry` for every enabled accessibility service.
- `AppOpsScanner` — Emits `AppOpsTelemetry` records for sensitive app-op grants (microphone, camera, package installation).
- `ReceiverAuditScanner` — Emits `ReceiverTelemetry` for broadcast receivers matching sensitive permission patterns (SMS, call interception).
- `FileArtifactScanner` — Emits `FileArtifactTelemetry` for file paths that match known spyware artifact patterns.
- `ProcessScanner` — Emits `ProcessTelemetry` for running processes of interest.
- `UsageStatsScanner` — Emits usage-statistics records for behavioral analysis.
- `DeviceAuditor` — Emits `DeviceTelemetry` records covering security-relevant flags: ADB enabled state, developer options, unknown sources, screen-lock posture, patch level, bootloader lock state, and others.
- `DeviceAdminGrantEmitter` / `InstallEventEmitter` — Event-based emitters that fire on device-admin grants and package install/uninstall events respectively, feeding the forensic timeline.

**Network / DNS**

- `DnsVpnService` (in `network/`) — Intercepts DNS queries via a local VPN loopback and emits `DnsEvent` records, each carrying the queried domain and the requesting app's UID and package (attributed by `ConnectionOwnerResolver`, §7.1). These records are one telemetry input for the `dns_monitor` rule service; imported Advanced Protection Intrusion Logging DNS events are a second input (including DNS-over-TLS resolutions the VPN cannot observe — see **Intrusion log import** below and §8.5).

**Bug-report analysis** (`scanner/bugreport/`)

Bug-report ZIP parsers are a separate family of emitters that extract structured telemetry from Android bug reports rather than from live device state. Modules include `TombstoneParser` (native crash tombstones → `TombstoneEvent`), `WakelockParser` (`WakelockAcquisition`), `BatteryDailyModule` (`BatteryDailyEvent`), `InstallTimeModule` (`PackageInstallHistoryEntry`), `PlatformCompatModule` (`PlatformCompatChange`), `DbInfoModule` (`DatabasePathObservation`), `AccessibilityModule`, `ActivityModule`, `AdbKeysModule`, `AppOpsModule`, `ReceiverModule`, and `GetpropParser`/`DumpsysSectionParser` for raw section extraction. The overarching coordinator is `BugreportModule` / `BugReportAnalyzer`. Every dumpsys wall-clock time of one import is read with a single `DumpsysClock` in the capture device's zone (`persist.sys.timezone`; UTC with a "times assume UTC" import note when absent), so modules never mix time bases and results do not depend on the analyzing device's zone.

**Intrusion log import** (`scanner/intrusionlog/`)

A third emitter family parses Android 16 Advanced Protection → Intrusion Logging exports (offline import, no live device access). `IntrusionLogParser` is a pure emitter over the per-day JSONL: `dns_event` → `ImportedDnsEvent` (fed to the `dns_monitor` service), `connect_event` → `NetworkTelemetry` (`network_monitor`), `security_event` → `SecurityLogEvent` (`security_log`). `IntrusionLogAnalyzer` coordinates the ZIP stream; `ArtifactSniffer` routes an imported ZIP to this family or to bug-report analysis. See §8.5 for the full flow.

**Record builders** (`sigma/`)

Every family hands its typed records to the rule engine and the telemetry store the same way: a record builder projects each record through its `toFieldMap()` into a `StoreRecord` (the field map plus an optional stable source-event key). `LiveRecordBuilders` covers the live services, `BugReportRecordBuilders` the bug-report services, and `IntrusionLogRecordBuilders` the intrusion-log services (`network_monitor`, `security_log`; imported DNS goes to the same `dns_monitor` service as live DNS). The writer session (§5.1) evaluates and stores exactly these records.

**Purity contract**

The purity contract — emitters produce structured records, period — is statically enforced by `PureEmitterContractTest` ([#136] B1/B2), which fails the build on `Finding` construction or level-mutation outside the evaluator and on any severity-shaped field declared or emitted by a `toFieldMap()` type. A machine-readable telemetry schema remains tracked in [#137].

---

### 4.2 SIGMA rule engine (`sigma/`)

The rule engine is the single place detection logic runs. It is stateless relative to any single evaluation call: given a list of rules and a list of telemetry records, it returns findings.

**Classes**

| Class | Role |
|---|---|
| `SigmaRuleEngine` | Singleton coordinator. Loads bundled rules from `res/raw/` on startup, merges remote rules (default-repo rules may replace a bundled rule by id; custom-URL rules may only add new ids), holds the live `iocLookups` and `evidenceProviders` maps, and evaluates a chunk of `StoreRecord`s for one logsource service through `evaluateRecords(service, chunk, firstOrdinal)`; the typed `evaluate*` methods are thin wrappers over it. |
| `SigmaRuleParser` | Parses YAML rule documents into `SigmaRule` objects. Raises `SigmaRuleParseException` (non-swallowed) for required-field violations so bad bundled rules fail loudly at startup. Also exposes `parseCorrelation()` for correlation rule documents. |
| `SigmaRuleEvaluator` | Pure evaluation function: `(rules, records, service, iocLookups, evidenceProviders) → findings`. Filters rules by `logsource.service`, evaluates each rule's condition against each record, and calls `buildFinding()` when a condition matches. |
| `SigmaRule` | Data class representing a parsed detection rule. |
| `SigmaRuleFeed` | Fetches remote rules from the default rules repo (signature-verified, §4.3) and from any custom rule URLs in settings, returned by source. |
| `SigmaCorrelationEngine` | Evaluates `CorrelationRule` objects over correlation atoms (`TimelineAtom`: timeline rows and exact-precision stored facts, keyed by `AtomRef` = `Row(id)` / `Fact(id)`), matching temporal sequences (`temporal_ordered`), co-occurrence windows (`temporal`), and event counts (`event_count`), under a `CorrelationBudget`. |
| `CorrelationRule` | Data class representing a parsed correlation rule. |
| `TelemetryFieldMaps` | Extension functions (`.toFieldMap()`) that convert each typed telemetry class into the `Map<String, Any?>` record shape `SigmaRuleEvaluator` expects. Field names are `snake_case` to match SIGMA rule conventions. |
| `TemplateResolver` | Resolves `{variable}` placeholders in rule title and remediation templates using fields from the matched record. |

**What a rule declares**

A detection rule is a YAML document with these sections:

- `logsource.service` — names the telemetry type the rule targets. Supported services (verified in `SigmaRuleEngine`; the taxonomy↔engine wiring is gated by `ServiceActivationCrossCheckTest`): `app_scanner`, `device_auditor`, `process_monitor`, `dns_monitor`, `file_scanner`, `accessibility_audit`, `receiver_audit`, `appops_audit`, `tombstone_parser`, `wakelock_parser`, `battery_daily`, `package_install_history`, `platform_compat`, `db_info`, `network_monitor`, `security_log` (the last two activated by the intrusion-log import, §8.5).
- `detection` — one or more named selections, each mapping field names (with optional modifiers) to match values, plus a `condition` expression combining selection names with `and`, `or`, `not`.
- `category` — required top-level field, must be `incident` or `device_posture`. Missing or invalid category raises `SigmaRuleParseException` and fails the build.
- `level` — severity string (`informational`, `low`, `medium`, `high`, `critical`). The `SeverityCapPolicy` caps `device_posture` rules at `medium`.
- `display` — contains `triggered_title`, `safe_title`, `icon`, `evidence_type`, `summary_template`, `guidance`.
- `remediation` — list of strings (template-expanded at finding-build time).

**Field modifiers** (verified against `SigmaRuleParser.modifierFromToken`):

`contains`, `startswith`, `endswith`, `re` (regex, ReDoS-protected: length cap 500 chars, 1-second timeout, cache-bounded at 256 entries), `gte`, `lte`, `gt`, `lt`, `ioc_lookup`, `all`.

All string modifiers support list-valued fields element-wise; the `|all` combiner flips the default `any` quantifier to `all`.

**`ioc_lookup` is fail-closed** ([#136] R1). The modifier names a lookup registered in `ScanOrchestrator.initRuleEngine()`'s `iocLookups` map. If the name is not registered on the running binary — or the matcher names no lookup at all — the evaluator does NOT evaluate that matcher as false: it **skips the whole rule** (`SigmaRuleEvaluator.unevaluableRules()` computes the skip set, and `evaluate()` filters the rule out). Matcher-false was a fail-OPEN hole: under `condition: selection and not store_installed` a false matcher makes the negated gate true, so an unresolvable lookup would over-fire on every record instead of under-detecting. The same skip set gates `SigmaRuleEngine.computeAtomBindings()`, so a skipped rule cannot bind correlation atoms either.

A skipped rule is surfaced, never silent: `ScanOrchestrator` records one capability-skip entry per skipped rule per scan (a `ScannerFailure` with `exception = UNREGISTERED_IOC_LOOKUP`, carrying the `ruleId`). Those entries are deliberately NOT scanner failures — they are excluded from `ScanResult.isPartialScan` / `realFailureCount` (accepted under-detection is not a crashed scan), they are excluded from `computeDiff`'s `resolvedFindings` (rendering a skipped CRITICAL as "resolved" would be affirmative false reassurance), and they render as their own report section (§6.1). Build gates keep the registration honest: `IocLookupDefinitionsCrossCheckTest` reads the registered names straight out of `ScanOrchestrator.kt` and asserts no bundled or delivered rule names a lookup this build cannot resolve.

**Correlation over atoms (telemetry store Phase C, Task C2)**

Correlation runs inside the writer session's finishing transaction, after the scan's own timeline rows are inserted. `AtomReader` reads the atoms of the atom-bound categories: the scan's own rows (real ids) and the facts it observed (`atomsForScan`), plus — for a live scan only — a lookback of visible live rows and facts a `COMPLETE` live scan observed, stamped in `[scanStart - window, scanStart]` (`atomsBetween`). Imports, future-dated events, and rows or facts of `IN_PROGRESS`/`DELETING` scans never enter the lookback; an import correlates over its own atoms only. Day-precision facts are never atoms. Facts are categorized so they yield exactly the legacy timeline atoms (ruling R26): an install-history `UPDATE`/`UNINSTALL` is `package_update`/`package_uninstall`, never `package_install`, and a system-UID AppOps op is `system_permission_use`, never `permission_use`. A fact that a timeline row in an atom category stands in for (the row's `recordId`, or `sourceEventKey` = the fact's `sourceKey`) is left out, so an event binds once (live DNS `ioc_match` rows, and legacy event rows that survived the C3 cleanup because a signal lists them). Since C3 imports and live scans write no event rows — intrusion-log, usage-stats and bug-report module records are facts only — so ruling R17's row-to-fact pairing is moot and each such event binds once, as its fact. A re-read usage event is the fact an earlier live scan observed and gets no second observation, so it reaches a live scan's correlation once, through the lookback.

A signal's members are stored only in `signal_member` (`signalRowId`, `kind`, `refId`); the signal row's `details` carries `member_count`, never an id list, and its `correlationId` is `ruleId:` + h128 hex over the members sorted by `(kind, id)`. Every row delete first selects the signal rows it removes and deletes their members by id (primary-key prefix, never a scan of `signal_member`), releasing the facts they pinned (`TimelineRowDeleter`). The Timeline loads a signal's members on expand, 200 at a time (`ClusterMembers`), skipping and counting refs whose row or fact is gone. Legacy signals are moved by a one-time `SignalMemberBackfill` run from `StartupSweep` (per-batch lock and transaction; malformed rows left untouched; DataStore flag `signal_member_backfill_done`).

`CorrelationBudget` bounds the pass: 2 s per (rule, group) and 5 s in total (binding and grouping included), checked by deadline tests that return normally — never a throw inside the transaction. Groups are filtered to the rule's steps and run smallest first. Signals already found are kept; every unfinished or unstarted (rule, group) records `NotEvaluatedReason.CORRELATION_INCOMPLETE` (one entry per rule, at most 20 packages plus a count), shown in the report's not-checked section and as a separate Dashboard warning, never as a scanner failure.

**Bundled rules**

71 rule files (62 detection, 5 atom, 4 correlation) ship inside `app/src/main/res/raw/` and are loaded at startup by an explicit manifest in `SigmaRuleEngine.BUNDLED_RULE_IDS` (R8-safe, no reflection). The first four rules (`androdr-001` through `androdr-004`) drive IOC matching for package names, cert hashes, C2 domains, and APK file hashes respectively.

**Schema enforcement**

`BundledRulesSchemaCrossCheckTest` compiles the schema from `third-party/android-sigma-rules/validation/rule-schema.json` (the git submodule) and cross-checks it against the modifiers and services `SigmaRuleParser` actually recognizes. The build fails if parser and schema disagree — the submodule schema is the authoritative contract between the rule-authoring pipeline and the Kotlin engine.

---

### 4.3 IOC resolver (`ioc/`, `ioc/feeds/`)

The IOC resolver answers point queries: "is this package name / cert hash / APK hash / domain known-bad?" It does not evaluate rules.

**Supported indicator types and owning classes**

| Type | Runtime resolution | Bundled fallback |
|---|---|---|
| Package name | `IndicatorResolver.isKnownBadPackage()` → `indicators` table (Room) | `IocDatabase` (`known_bad_packages.json`) |
| Cert hash (SHA-256 or SHA-1) | `IndicatorResolver.isKnownBadCert()` → `indicators` table | `CertHashIocDatabase` (`known_bad_certs.json`) |
| APK file hash (SHA-256) | `IndicatorResolver.isKnownBadApkHash()` → `indicators` table | `ApkHashIocDatabase` (`known_bad_apk_hashes.json`) |
| C2 domain | `IndicatorResolver.isKnownBadDomain()` → `DomainBloomIndex` | `BundledDomainDatabase` (`known_bad_domains.json`) |

**Bundled lists are generated, not edited.** `known_bad_domains.json`, `known_bad_packages.json`, `known_bad_certs.json`, `known_bad_apk_hashes.json` and `known_campaigns.json` under `res/raw/` are produced only from the pinned `third-party/android-sigma-rules/ioc-data` by `python3 scripts/merge-ioc-data.py` (full rewrite, no appends; an entry removed upstream disappears). Each entry carries family, category, campaign, source and reference. Domain entries also carry `blockByDefault`: `BlocklistManager` blocks only that subset (`BundledDomainDatabase.blockedDomains()`); every other bundled domain is for attribution and cold start. The CI job `bundle-provenance` runs `merge-ioc-data.py --check` and fails if a committed list differs from what `ioc-data` generates.

Domain lookups never touch Room on the hot path. `DomainBloomIndex` is a bloom filter over a sorted 64-bit hash array built in memory at cache-refresh time. A query for `c2.evil.com` walks the label hierarchy (`c2.evil.com` → `evil.com`) so a blocklist entry on the parent domain catches all subdomains. The bloom-negative fast path costs approximately 150 ns, keeping the VPN packet-read thread unblocked.

The known-good side is handled by `KnownAppResolver` / `KnownAppDatabase` (Plexus + UAD feeds; the bundled `known_good_apps.json` holds about 14 000 apps) and `OemPrefixResolver`.

**ioc-data resolvers without Room.** Three lists are loaded straight from `ioc-data` files, each with a bundled `res/raw/` seed for cold start, a remote refresh on the 12-hour cycle through `IocDataManifest` (fail-closed against `ioc-data.sha256`), and an in-memory swap:

- `OemPrefixResolver` (`known-oem-prefixes.yml`) — OEM/system package-name prefixes and trusted app-store installers. An `unconditional` section applies to every device; `conditional` blocks apply only when their `manufacturer_match` / `brand_match` contains the device's manufacturer or brand (`DeviceIdentity.local()` for live scans, `DeviceIdentity.fromSystemProperties` for bug reports). **Installer trust** is exact membership in the applicable installer set (`isTrustedInstaller`): never inferred from a package prefix (#267), and an OEM store is trusted only on its own ecosystem (#280).
- `BrandImpersonationResolver` (`brand-names.yml`, `brand-domains.yml`, #299) — display-name variants and official domains of impersonation-protected brands. Names match by Unicode word boundary after NFKC normalisation and stripping of invisible format characters; domains match the scope URL's host by label-boundary suffix. A fetched file that fails the sanity bounds is rejected whole. It backs androdr-092 (a WebAPK whose label names a brand but whose scope is not on that brand's domain) and androdr-093 (a sideloaded app whose label names a brand).
- `TrackerRegistry` (`trackers.yml`) — the privacy scan's tracker list (Chapter 12).

The `iocLookups` registered in `ScanOrchestrator.initRuleEngine()` are `package_ioc_db`, `cert_hash_ioc_db`, `domain_ioc_db`, `apk_hash_ioc_db`, `known_good_app_db` (known-app DB in a trusted category, or an OEM prefix for this device), `trusted_installer_db`, `brand_name_db` and `brand_domain_db`.

**Feed ingesters** (`ioc/feeds/`)

| Ingester | Indicator type(s) | Source |
|---|---|---|
| `StalkerwareIndicatorsFeed` | Package names | `stalkerware-indicators` GitHub repo |
| `StalkerwareCertHashFeed` | Cert hashes | stalkerware-indicators |
| `MalwareBazaarCertFeed` | Cert hashes | registered, but a stub that returns no entries (API integration pending) |
| `MvtIndicatorsFeed` | Domains, package names | MVT (Mobile Verification Toolkit) public indicator list |
| `HaGeZiTifFeed` | Domains | HaGeZi threat-intelligence feed |
| `UadKnownAppFeed` / `PlexusKnownAppFeed` | Known-good apps | UAD-ng + Plexus |
| `PublicRepoIocFeed` | All types, plus campaigns and popular apps | `android-sigma-rules` public repo `ioc-data/` directory (run by `IntelRefresher`, not `IndicatorUpdater`) |

`ZimperiumIocFeed` exists in `ioc/feeds/` but is not registered in `AppModule`, so it never runs. CVE data (`CveRepository`) comes from the OSV Android `all.zip` and the CISA Known Exploited Vulnerabilities feed.

ThreatFox is not fetched on-device: `ThreatFoxDomainFeed` was retired in 2026-11, after ThreatFox removed its public export and put the replacement behind a per-user Auth-Key. ThreatFox indicators reach devices through the rules repo's `ioc-data/`. `IndicatorUpdater.RETIRED_SOURCE_IDS` purges a retired feed's leftover rows.

**What the app does with a hostile feed body.** Every remote body is treated as attacker-controlled even over pinned TLS, because a pin vouches for the host, not the content. Bodies are read through `Reader.readTextCapped` (`util/CappedRead.kt`), a streaming cap that stops past the limit instead of buffering first (`SafeHttpFetch`, `SigmaRuleFeed`, `MvtIndicatorsFeed`, `CveRepository`; the remaining feeds are a tracked follow-up, gated by `NetworkBodyReadGateTest`). The caps bound *unbounded* input; they are not a heap budget, so each is sized to its heap cost. The OSV `all.zip` is inflated under a per-entry cap (an over-cap entry is skipped, not fatal) and a total cap at least 4× over the live feed (the abort), and both CVE feeds remember an ETag only after the body parsed to rows, so a bomb, a truncated body or an empty result is never cached as Not-Modified. `MvtIndicatorsFeed` fetches campaign STIX only from the three repos the upstream registry points at (`ALLOWED_CAMPAIGN_PREFIXES`, with plain path segments only — `..` is normalised server-side via 307 — redirects not followed, ≤32 distinct refs, 2 bodies in memory at once; note GitHub serves a repo's fork network under the same raw prefix by commit SHA, so the gate is the repo's network, not its default branch); `MvtCampaignsTest` cross-checks the list against the rules repo's `validation/allowed-sources.json`. A remote rule file nested too deeply to parse costs that file (`StackOverflowError` is an `Error`, so it would otherwise pass every `catch (e: Exception)` up to the scan coroutine) and is reported with the other rejected files.

**Orchestration and deduplication**

`IntelRefresher` runs the whole refresh for all three callers (the 12-hour worker, the Dashboard's pre-scan refresh and the Settings "Update" button) so every run records feed health the same way. Within it, `IndicatorUpdater` is the bulk indicator orchestrator. It fetches all package, domain, and cert-hash feeds in parallel (`coroutineScope` + `async`), converts results to the unified `Indicator` entity, and upserts into the `indicators` Room table in bounded chunks. After each feed it evicts, per (source, type) it returned, rows older than the run (`deleteStaleEntriesOfType`), so a collection whose download failed is never evicted. A `Mutex` prevents concurrent update runs. After all feeds complete, `IndicatorResolver.refreshCache()` rebuilds the in-memory caches and the `DomainBloomIndex` atomically.

Deduplication uses the `(type, value)` key with insert-or-replace, governed by `SourceRank`: when two sources carry the same value, a lower-ranked feed never overwrites a value a higher-ranked source owns (rules repo 100, MVT 80, stalkerware 60, MalwareBazaar 40, HaGeZi 10, unknown sources 0). Feeds are written in ascending rank. The resolver treats bundled entries as rules-repo content: a stored row wins over a bundled entry only when its source ranks at least as high as the rules repo (`outranksBundle`, [#143]).

Feed-level cursor state (last-fetched timestamps) and per-indicator provenance (`source`, `fetchedAt` fields on `Indicator`) are persisted in the database, making the ingest pipeline auditable after the fact.

**Feed health (`feed_health`)**

Every layer turns a failed fetch into an empty result, so without a record a dead feed looked like a quiet one. `FeedHealthRecorder` writes one `feed_health` row per logical feed on every `IntelRefresher` run: `lastAttemptAt`, `lastSuccessAt`, `lastError` and `consecutiveFailures`. The feeds are `sigma_rules` and `public_repo_ioc` (the two critical feeds), `indicators` and `known_apps` (each a sum over several sub-feeds, so one dead sub-feed can be masked), `oem_prefixes`, `brand_registry`, `tracker_registry` and `cve`. Settings lists them, critical first, and marks a feed stale per feed (never by a global newest time): after 36 hours without success for a critical feed, 3 days for the others, or after 3 failures in a row. `lastError` is not shown in the UI, since it can carry attacker-influenced text. `DeviceAuditor` reads the same rows for the stale-intel finding androdr-114 below.

**Signed intel releases (`integrity/`, #238)**

Remote content from the default rules repo is trusted only through a signed release index. `SignedReleaseVerifier` fetches `release.json` and `release.json.sig`, verifies the OpenSSH `SSHSIG` signature (`SshSig`) against the two owner FIDO2 keys baked into `ReleaseKeys` (touch and PIN/fingerprint flags required), and refuses a version below the rollback floor `max(persisted floor, BuildConfig.MIN_RELEASE_VERSION)`; the build-time floor is the pinned submodule's release. `SigmaRuleFeed` and `IocDataManifest` use `rules.sha256` / `ioc-data.sha256` only when their SHA-256 equals the signed entry, so every per-file hash check hangs off the signature. For the default repo the rule file list is the keys of the signed `rules.sha256`; the unsigned `rules.txt` is not read, so it cannot strip a rule. Every file a signed manifest lists must arrive and match: one whose body never arrives (fetch null or thrown, size cap included) makes the feed `release_unreachable`, one that arrives but does not match, is not a rule, or exceeds its size limit makes it `release_mismatch`, and mismatch wins when both happen (the files that did verify still load; `IocDataManifest` collects `ioc-data` file failures of both kinds from every consumer during a refresh and reports them in the `public_repo_ioc` check). Any refusal fails closed: no remote content the refusal covers is used (bundled content stays, and the engine keeps its last verified default-repo rules), and the floor rises only when both manifests fully matched the same release. Custom rule URLs from settings are outside this scheme: they load unsigned, may not be the default repo itself, and may not replace a bundled or default-repo rule id. Refusals are recorded as the `sigma_rules` / `public_repo_ioc` feed_health reason (`IntegrityReason`):

| Reason | Meaning | Class |
|---|---|---|
| `signature_invalid` | bad, unparseable or unknown-key signature, wrong namespace, missing flags, or an index that is not format 1 | integrity |
| `rollback_refused` | validly signed, but `version` is below the floor | integrity |
| `release_unreachable` | `release.json`, its signature, a manifest or a file a signed manifest lists could not be fetched (a missing `.sig` included) | outage |
| `release_mismatch` | a manifest's hash differs from the signed index, or a file a signed manifest lists arrived but does not match | integrity |

Refusal is always immediate; only the alarm waits, and the alarm policy is the rule's, not the app's. For each critical feed `FeedHealthRecorder` keeps two failure-run starts in `FailureRunTracker` (settings DataStore), updated with its single feed_health write: `INTEGRITY` starts on an integrity-class reason, survives a change of code within the run, and is cleared by a success or any other failure; `ANY` starts on the first failure of any kind after a success and is cleared only by a success. A stored start later than the current time (the wall clock went back) restarts at the current time. `DeviceAuditor` emits two facts through `IntegrityStatus.facts`: `intel_integrity_failure_ms` and `intel_critical_failure_ms`, the longest current run over the critical feeds, each measured as the row's `lastAttemptAt` minus the run start. That is how long the failure has been re-observed, not its age at audit time, so a single failure left in the row stays short however late the next audit comes, and a fresh install whose first refresh failed reads 0. The `device_auditor` rule androdr-114 (medium) fires on `intel_integrity_failure_ms >= 1 h` or `intel_critical_failure_ms >= 36 h`. One hour outlasts the per-file caching of `raw.githubusercontent.com` after a legitimate publish, which can briefly serve a new `release.json` with the old `.sig` (`signature_invalid`), an older signed index after a restart (`rollback_refused`), or a manifest the index does not name (`release_mismatch`). 36 hours is three missed 12-hour cycles, and also bounds an attacker who alternates tampering with dropped connections to reset the integrity run. Publishing (the owner signs with `scripts/sign-release.py` on the rules branch) is described in the rules repo README.

---

### 4.4 Findings

When `SigmaRuleEvaluator` matches a rule against a telemetry record, it produces a `Finding` via the internal `buildFinding()` factory (the only sanctioned construction path — bypassing it risks severity-cap violations). A `Finding` carries:

- `ruleId`, `title` — rule identity and display title (template-expanded from the matched record)
- `level` — severity after `SeverityCapPolicy.applyCap()` (caps `device_posture` rules at `medium`)
- `category` — `FindingCategory` enum: `DEVICE_POSTURE`, `APP_RISK`, or `CORRELATION` (a correlation signal, shown as "Warning signs that add up")
- `tags` — MITRE ATT&CK and other tags from the rule
- `remediation` — list of template-expanded remediation strings
- `iconHint`, `guidance` — UI hints sourced entirely from the rule YAML
- `triggered` — `true` for a positive match; `false` when `report_safe_state: true` and the condition did not match (safe-state reporting)
- `evidence` — structured evidence record (e.g., the matching IOC entry), or `Evidence.None`
- `matchContext` — shallow copy of the matched telemetry record's scalar fields (for display and export)

Each finding is serialized via `kotlinx.serialization` and stored as one `scan_finding` row of its scan by the writer session (§5.1), with the `recordId` of the stored fact it matched. A triggered finding on an event record gets an `alertKey` and belongs to a lasting alert (§5.5); other findings are state findings. Screens read findings through `FindingsRepository` (for example `latestLive()` for the Apps screen) as `Flow`s, so they update when a scan completes.

Because all display metadata (title, icon, guidance, remediation text) lives in the rule YAML rather than in Kotlin, adding a new detection never requires touching UI code.

---

### 4.5 Example end-to-end walkthrough

The following steps trace a stalkerware app from installation to a user-visible finding.

1. **Telemetry emission.** `AppScanner.collectTelemetry()` enumerates installed packages and, for the stalkerware app, builds an `AppTelemetry` record with `packageName = "com.example.trackview"`, `certHash = "a3f7…"` (SHA-256 of the signing cert), `apkHash = "9c12…"` (SHA-256 of the APK file), `isSystemApp = false`, `isSideloaded = true`, and several entries in `permissions` (e.g., `ACCESS_FINE_LOCATION`, `RECORD_AUDIO`). No IOC lookups happen here.

2. **Field-map conversion.** `LiveRecordBuilders.apps()` calls `toFieldMap()` on each `AppTelemetry` instance, producing `StoreRecord`s whose field map is the `Map<String, Any?>` shape `SigmaRuleEvaluator` expects; the writer session passes them in chunks to `SigmaRuleEngine.evaluateRecords("app_scanner", …)`. The field name for the package identifier in the map is `package_name`.

3. **Rule load.** `SigmaRuleEngine` has already loaded `sigma_androdr_001_package_ioc.yml` at startup. Its detection section is:
   ```yaml
   detection:
     selection:
       package_name|ioc_lookup: package_ioc_db
     filter_system_app:
       is_system_app: true
     condition: selection and not filter_system_app
   ```
   The `ioc_lookup` modifier tells the evaluator to call the lambda registered under the key `package_ioc_db` in the `iocLookups` map.

4. **IOC resolution.** The `package_ioc_db` lambda delegates to `IndicatorResolver.isKnownBadPackage("com.example.trackview")`. The resolver checks the in-memory `IndicatorCache` (populated from the `indicators` Room table by the most recent refresh) and the bundled `IocDatabase` (`known_bad_packages.json`); a cached row wins only when its source outranks the bundle, otherwise the bundled entry, then the lower-ranked cached row. The package is found; a non-null `BadPackageInfo` is returned.

5. **Condition match.** `is_system_app` is `false`, so `filter_system_app` evaluates to `false`, `not filter_system_app` is `true`, and `selection and not filter_system_app` is `true`. `SigmaRuleEvaluator.buildFinding()` produces a `Finding` with `ruleId = "androdr-001"`, `title = "Known Malicious Package"`, `level = "critical"`, `category = APP_RISK`, and `remediation = ["Uninstall this app immediately."]`.

6. **Persistence.** The scan's writer session (`ChunkedScanWriter`) stores each record as a fact and observation and the finding as a `scan_finding` row as it goes, then `Session.finish` completes the scan (`IN_PROGRESS` → `COMPLETE`), writes its Timeline finding rows, attaches alerts, and runs correlation, in one transaction.

7. **UI update.** The apps-screen `ViewModel` observes `FindingsRepository.latestLive()` as a `Flow`. Because the scan is hidden until its finishing transaction, the screen never sees a half-saved scan; it recomposes and displays the finding with its title, severity badge, and remediation text — all sourced from the rule YAML.

8. **Report export.** When the user requests an export, `ReportExporter` streams the scan's report through `ReportFormatter` (findings with remediation text, a logcat snapshot, and the scan's stored telemetry) into a plaintext file in `cacheDir/reports/`, served via `FileProvider` to the Android share sheet (§6).

---

[#143]: https://github.com/yasirhamza/AndroDR/issues/143

---

## 5. Data layer

### 5.1 Room database

All persistent state lives in a single Room database declared in `AppDatabase` (schema version 23 at time of writing). The tables that matter to detection and storage are:

| Entity | Table | Purpose |
|---|---|---|
| `ScanResult` | `ScanResult` | One row per scan: summary columns, `scannerErrors` (including capability skips), `source`, `state` (`IN_PROGRESS`, `COMPLETE`, `DELETING`) and `telemetryState` (`NONE`, `STORED`, `PARTIAL_RETENTION`, `FAILED`, `FAILED_PARTIAL_RETENTION`). It no longer holds findings; they are `scan_finding` rows |
| `RecordBody` | `record_body` | The stored content of a record, keyed by a 16-byte hash of the content (`hash`). `encoding` is plain JSON (0) or Deflate with a preset dictionary (1, selected by `dictVersion`); `rawBytes` is the decoded size. Identical content is stored once |
| `TelemetryFact` | `telemetry_record` | One **fact**: a distinct telemetry record, stored once however many scans or imports observed it. Identified by the unique `(service, factKey)`; points at its content through `bodyHash`; carries the computed `subjectKey`, `eventTime`, `timePrecision`, `category` and `packageName`, and the first observation's envelope (`firstSource`, `firstCapturedAt`, `firstStrippedKeys`) |
| `ScanObservation` | `scan_record` | One **observation**: one scan's or import's sighting of a fact. Primary key `(scanId, service, ordinal)`; `recordId` names the fact; also carries `eventTime`, `source` (`TelemetrySource`), `capturedAt` and `strippedKeys`. An exact duplicate within one scan is dropped (unique `(scanId, recordId)`) |
| `SignalMember` | `signal_member` | The members of a correlation signal: `(signalRowId, kind, refId)`, where `kind` says whether `refId` is a `forensic_timeline` row or a fact |
| `ScanFinding` | `scan_finding` | One finding of one scan, with the `recordId` of the fact it matched, `kind`, `triggered`, `alertKey` (set on findings that belong to an alert) and `alertId` |
| `Alert` | `alert` | The lasting record of an incident: opened by the first finding with its `alertKey`, kept across scans, closed only by a person. Never deleted by scan deletion or "Clear all" |
| `EventWatermark` | `event_watermark` | Per live event service, the position up to which live events have been collected, and the scan that advanced it |
| `DnsEvent` | `DnsEvent` | DNS queries intercepted by `DnsVpnService`, with timestamp, the sending app's uid and package, whether it was blocked, and optional match reason |
| `ForensicTimelineEvent` | `forensic_timeline` | Finding rows, correlation signals, detected changes (first-seen package installs, device-admin grants), IOC-matched live DNS hits, the persistent audit / "import interrupted" rows, and the latest privacy scan's information entries (`PRIVACY_SCAN`, 12.9). Event records (intrusion-log, usage-stats, bug-report module events) live only in the telemetry store since C3; legacy event rows of pre-store (`NONE`) scans remain |
| `Indicator` | `indicators` | IOC feed entries: package names, cert hashes, APK hashes, and C2 domains sourced from all configured feeds |
| `FeedHealth` | `feed_health` | One row per logical threat-intel feed: last attempt, last success, last error, failure streak (§4.3) |
| `KnownAppDbEntry` | `known_app_entries` | Known-good app cache (Plexus + UAD-ng) for false-positive suppression |
| `CveEntity` | `cve_entries` | CVE records for unpatched-CVE detection |
| Privacy entities | `privacy_*` | The privacy scan's own tables (§12.3) |

A fact is visible to readers only while one of its observations belongs to a `COMPLETE` scan, or while it is pinned (referenced by a triggered finding, an alert, a signal member or a timeline row) after its observations were removed. The terms fact, observation, snapshot record and event record are defined in the Glossary at the end of this document.

List fields of `ScanResult` (`scannerErrors`, `bugReportFindings`) are stored as JSON via Room `TypeConverters`, and each `scan_finding` row holds its `Finding` as JSON (`findingJson`). This means rule-level changes — new fields in a `Finding`, new display metadata from YAML — do not require a DB migration; only entity shape changes need a migration entry in `Migrations.kt`.

**Writer sessions.** Every live scan and every import evaluates and stores telemetry through one path, `ChunkedScanWriter`. `begin` inserts the scan `IN_PROGRESS`, which keeps it hidden from readers. The session then takes record chunks per service: each chunk is evaluated by `SigmaRuleEngine.evaluateRecords` and stored by `TelemetryStore.persistChunk` (content, facts, observations), and its findings become `scan_finding` rows. `Session.finish` runs one transaction (`ScanWriteRepository.finish`): the scan's Timeline finding rows, correlation (§4.2) with its signals and state findings, alerts for the scan's alert keys, the guarded `IN_PROGRESS → COMPLETE` update, the event watermarks and the summary columns. A failed writer calls `abort`, which deletes what the session wrote. Callers hold `ScanLock.withWriter` for the whole session; `ScanLock` is the store's single writer lock, always taken outside any Room transaction.

**Disk space.** Before an import, `ImportPreflight` sums the archive's uncompressed entry sizes from the ZIP central directory (no inflation) and asks `StoragePreflight.check`. `ImportArchive` rejects an archive whose central directory and local headers classify it differently (#418). During an import a fixed 150 MB reserve is checked before each chunk (`StoragePreflight.CHUNK_RESERVE_BYTES`). An import that hits the reserve continues evaluate-only: findings are still recorded, the rest of its telemetry is not stored (`telemetryState = FAILED`), and the import card says how much space to free. A live scan that hits a full disk falls back the same way.

### 5.2 Retention and auto-prune

Three rules govern what is kept.

**Telemetry store retention.** `TelemetryRetention` runs in `IocUpdateWorker.doWork()` after the IOC fetch, in keyset batches. Each batch takes `scanMutex.tryLock()` outside its Room transaction; if a scan or import holds the lock, the cycle stops and the next one starts again.

- **Snapshot observations** are kept for the newest N completed live scans. N is `SettingsRepository.snapshotRetentionScans`, default 20, minimum 1.
- **Live event observations** are kept for 30 days, by event time.
- **Import observations** are kept until the user deletes the import.
- **Pinned facts** are always kept. A batch removes only facts left with no observation and no pin, so a pinned fact outlives its observations and still decodes from its `first*` envelope.
- A `STORED` scan that loses any observation becomes `PARTIAL_RETENTION`; a `FAILED` scan that loses any becomes `FAILED_PARTIAL_RETENTION`, so the report never presents a post-retention count as what was stored before the failure.

**30-day prune.** The same worker also prunes `DnsEvent` and `forensic_timeline` rows older than 30 days (live-scan rows only: imports, persistent rows and the privacy scan's entries are kept):

```
val thirtyDaysAgo = System.currentTimeMillis() - (30L * 24 * 60 * 60 * 1000)
scanRepository.pruneOldDnsEvents(thirtyDaysAgo)   // → DnsEventDao.deleteOlderThan()
database.withTransaction { timelineRows.olderThan(thirtyDaysAgo) }   // TimelineRowDeleter
```

**Scans.** `ScanResult` rows are not auto-pruned; they persist until the user deletes a scan from the history screen, which asks for the device credential by the same rule as alert close (`DeviceSecurity.credentialOf`: `NoSecureLock` is honoured only on a device that really has no secure lock). Deleting a scan writes a persistent audit row, marks the scan `DELETING`, then removes its observations in batches. A crash is finished by the startup sweep. Alerts and pinned facts survive deletion.

### 5.3 Cloud backup disabled

`android:allowBackup="false"` is set in `AndroidManifest.xml`. Scan data, IOC indicator rows, and timeline events are never transmitted to Google's automatic backup infrastructure. Users who uninstall the app lose all stored data; this is intentional.

### 5.4 IOC indicator model and STIX2

The `Indicator` entity is the unified runtime indicator row: one row per `(type, value)` pair — where `type` is `package`, `domain`, `cert_hash`, or `apk_hash` — plus attribution and provenance fields (`family`, `category`, `campaignKey`, `severity`, `description`, `source`, `reference`, `fetchedAt`). `(type, value)` is the primary key, with insert-or-replace semantics and `SourceRank` precedence (§4.3), so contributions from multiple feeds converge to a single row.

STIX2 serialization lives in `StixBundle.kt` (in `ioc/`). The extension function `List<Indicator>.toStixBundle()` converts indicator rows into a minimal STIX2.1 bundle of `indicator` objects. Its one caller is the Settings STIX2 export (§6.4). `MvtIndicatorsFeed` parses MVT's campaign STIX2 files with its own parser (`parseStix2`).

### 5.5 Alerts

A finding on an event record (a DNS query, a security-log event, an install-history entry, …) describes something that happened once, so it must not vanish when the next scan no longer sees it. Such a finding gets an `alertKey` (`AlertIdentity.recordKey`: h128 of rule id, fact id, evidence type and matched value — never IOC row ids or feed metadata, so it is stable across an IOC re-sync) and belongs to an `alert` row. The first finding with a key opens the alert in the session's finishing transaction; later findings with the same key attach to it and update `lastActivityAt`. Correlation findings and findings on snapshot records are state findings and get no alert.

- **Counting.** Alerts are counted and listed per group of rule and matched value (`AlertIdentity.groupValue`: the evidence's matched value, else the record's package), so a flood of one indicator or one app shows as one group with a count and cannot bury another. The Dashboard's current-findings count is the latest scan's state findings plus the number of open groups (`OPEN_ALERT_COUNT`).
- **Closing.** Only a person closes an alert, from the Dashboard's open-alerts card (`OpenAlertsCard`: Close, or Close selected). The button is a `ProtectedButton`, which drops touches delivered while another window covers the app (tapjacking). The close then asks for the device credential (`ConfirmCredential`). `FindingsRepository.close` / `closeGroups` refuse anything but a confirmed credential, or a "no secure lock" result that a re-check of `KeyguardManager.isDeviceSecure` confirms (`DeviceSecurity.credentialOf`); scan deletion in History uses the same rule. A close records `closedWithCredential` and an optional note, and writes one persistent `alert_closed` Timeline row in the same transaction.
- **Lifetime.** Alerts are never deleted: deleting scans or "Clear all" keeps the alert, its evidence (`evidenceJson`) and the fact it pins. Reports list alert groups, with exact counts and a sample of recent alerts, through `AlertReportSource`.

### 5.6 Timeline

The Timeline screen (`ui/timeline/`, spec §6) shows one union of visible event facts from the telemetry store and visible `forensic_timeline` rows (finding rows, correlation signals, detected changes, live DNS IOC hits, audit rows, privacy-scan entries). `TimelineQueries` builds it as two keyset arms in one `UNION ALL` statement (rows by `startTimestamp`, facts by `telemetry_record.eventTime`), merged in display order by `TimelineDao.page`; nothing is read by `OFFSET` and nothing is capped. Visibility follows the store's rules: a fact needs an observation in a `COMPLETE` scan or a pin.

- **Filters** (`TimelineFilter`): one scan, one package, one telemetry source, a time range, severities, "findings and evidence only", and a search over columns (never over decoded bodies). The view groups by date or by scan (`TimelineGroupMode`), with counts on every header.
- **Clusters.** A correlation signal shows as one card whose members load on expand, 200 at a time (`ClusterMembers`, §4.2).
- **Exports.** Plain text and CSV (`TimelineExporter`, §6.3), streamed page by page with the export filter `exportable` set, which leaves the privacy scan's entries out.

---

## 6. Reporting and export

### 6.1 ReportFormatter

`ReportFormatter` is a stateless `object` whose one entry point, `writeScanReport()`, streams a plaintext report for one scan to a `Writer`: the findings (`FindingsView`, with the campaign vocabulary and rule scopes), the logcat capture, and the scan's own stored telemetry read through `StoredTelemetrySource` (`TelemetryReader`), one generic section per service, record by record. Nothing but the findings and one batch of records is held in memory. Every line passes through `escapeForReport`, which renders `\` and every character in Unicode categories Cc, Cf, Zl, Zp, Co, Cn and Cs as `\uXXXX`, so no device-controlled string, field key, or value nested in a list or map can emit a raw line break, a bidi override, or an ambiguous escape. A `TELEMETRY SECTION` line states what the store holds for the scan (`STORED`, or why not: `PARTIAL_RETENTION`, `NONE`, `FAILED`; a `FAILED` scan that stored records before the disk filled says how many). An imported `dns_monitor` record carries no `is_blocked` or `reason` at all (AndroDR was not in the path, so there is no tunnel verdict to state, R22); a live scan's `dns_monitor` section carries a note that a null `reason` means the tunnel had no match at query time. Each record is one block (a `[n] captured` header, then its own `key: value` lines), which the adversary harness's record-scoped `@anchor => regex` assertions rely on. The import screen's Export writes the import's scan report through this same path (C3 retired the separate bug-report timeline export, `TimelineFormatter`).

The report is split into two independently selectable sections via the `ExportMode` enum:

- `FINDINGS_ONLY` — verdict, device checks, campaign detections, per-app findings, bug-report findings. When any rule produced no verdict, a `WHAT THIS SCAN COULD NOT CHECK` section lists them grouped by `NotEvaluatedReason`, one line per rule: a rule this build cannot evaluate (unresolvable `ioc_lookup`), artifact paths the device refused (#366), or a correlation rule whose legs had no events to bind to (#370). The findings list above it is incomplete in a known, named way rather than silently short, and the verdict line points at the section so "your phone appears secure" never stands alone. The section rides `FINDINGS_ONLY` because it is a caveat on the findings list; feed-controlled text in each line (lookup name, rule title, rule id) is sanitized to printable ASCII and length-capped by `util/reportSafe` before it reaches the report.
- `TELEMETRY_ONLY` — the scan's stored telemetry (every service it recorded) and the application log. Intended for analyst handoff: the recipient can run their own rules against the stored records without being biased by the device's current ruleset.
- `BOTH` — default; produces the full report.

### 6.2 ReportExporter

`ReportExporter` is the one report path (pinned by `SingleReportPathTest`): the Share flow, the History sheet, the Bug Report screen and the debug harness receiver all go through it. `export(scan, mode)`:

1. Deletes files older than one hour from `cacheDir/reports/` (also done at startup by `StartupSweep`).
2. Streams `ReportFormatter.writeScanReport()` through a buffered UTF-8 writer into `androdr_report_<timestamp>.txt.part`, then renames it into place (a failed write leaves nothing behind).
3. Returns a `FileProvider` URI (`${applicationId}.fileprovider`) that the caller passes to the Android share sheet.

`summary(scan)` is what the History sheet shows (verdict counts and the scan's stored services), and `exportEstimate(scan)` is what the export dialog states (record count, decoded size, and the categories of telemetry included). The report's telemetry is always the scan's own stored records; there is no last-scan cache. Bug-report analysis (not the export) enriches APK hashes from the newest stored live scan's app records (`TelemetryReader.latestLive`, within `APP_ENRICHMENT_MAX_AGE_MS`, 5 minutes), or from a fresh app collection; enrichment data is never stored under the import.

Logcat capture is scoped to AndroDR's own process (`--pid`) and to a specific list of AndroDR log tags, capped at 500 lines. System-wide logs are never captured. The `FileProvider` path configuration is at `res/xml/file_paths.xml`, which exposes only the `cache/reports/` subdirectory.

### 6.3 Timeline export

`TimelineExporter` serializes `ForensicTimelineEvent` rows to either plaintext (human-readable, date-grouped) or CSV (machine-readable, with all IOC and correlation fields preserved). The CSV format includes `rule_id`, `correlation_id`, `member_refs` (a signal's still-existing members from `signal_member`, as `kind:id`), and `kind` columns so downstream tools can distinguish finding rows from correlation signals and reconstruct which rule fired.

### 6.4 STIX2 export

For forensic tool interoperability, Settings can export the visible Timeline rows that name a package or an indicator (the first row per distinct package/indicator/hash, streamed through `ForensicTimelineEventDao.visibleAfter`, which leaves out the privacy scan's entries) as a STIX2.1 indicator bundle, using `List<Indicator>.toStixBundle()` from `StixBundle.kt`, written to `cacheDir/reports/androdr_indicators_<timestamp>.stix2.json` and shared through the same `FileProvider`. This allows handoff to threat-intelligence platforms that consume STIX2 without requiring a custom importer.

### 6.5 Share model

All sharing is user-initiated: the user taps "Export" in the history, import, Timeline or Settings screen, the share sheet appears, and the user chooses a destination. There is no automatic upload path and no background exfiltration route. This is a consequence of Design Principle 4 (chapter 2) and is enforced by construction — `ReportExporter` returns a `Uri` that must be handed to an explicit `Intent.ACTION_SEND`; no code path calls a network API.

---

## 7. DNS monitor

### 7.1 DnsVpnService

`DnsVpnService` (in `network/`) extends Android's `VpnService` and implements a local loopback tunnel that intercepts DNS traffic only. When started, it establishes a virtual TUN interface addressed at `10.0.0.2/32`, with a virtual DNS server at `10.0.0.1`. The only route is `10.0.0.1/32`, so the tunnel carries only DNS queries sent to that server; all other traffic bypasses it.

The service parses each DNS query, resolves it via a single shared upstream socket, and injects the response back into the TUN interface for the querying app. A query matching the static blocklist (`BlocklistManager`) or an IOC domain is logged with a reason; whether it also receives an NXDOMAIN response depends on two settings: `blocklistBlockMode` (default on) and `domainIocBlockMode` (default off, detect-only).

**App attribution.** `DnsQueryAttribution.ownerOf` takes the query packet's source address and port (the app's side of the socket) and asks `ConnectionOwnerResolver`, which calls `ConnectivityManager.getConnectionOwnerUid` (API 29+, a privilege the platform grants the active VPN) and maps the uid to a package (cached per uid). A failed or empty lookup is recorded as unknown (uid -1), never guessed; a uid with no package keeps its uid and is labelled for what it is (for example 1051, the system resolver that queries on apps' behalf, or `system`). Below API 29 every query is unknown. The privacy scan's network evidence (Chapter 12) depends on this attribution. DNS events are batched via a `DnsLogBuffer` and flushed to `ScanRepository.logDnsEventsBatch()` periodically, rather than one Room transaction per query, to keep battery impact minimal.

The upstream address is **the device's own configured resolvers** (issue #303, app version 0.9.0.612+) — never a hardcoded third-party server. `UnderlyingDnsTracker` (same package) answers "what are the device's real, non-VPN DNS resolvers right now?": it takes a synchronous `ConnectivityManager` snapshot at VPN start (so there is no startup blind window) and then follows a `NetworkCallback` restricted to `INTERNET` + `NOT_VPN` + `VALIDATED` networks, so a network Android itself refused to use cannot become the monitor's upstream. It publishes the winning `(network, ordered resolvers)` pair; the most recently reported live network wins and IPv4 entries order before IPv6.

`UpstreamResolver` consumes that pair. Its channel identity is `(network, address)`: the socket is `protect()`ed, bound to the selected network with `Network.bindSocket()`, and `connect()`ed to the resolver, so it is reopened whenever either the network or the address changes (a connected UDP socket pins its source address at `connect()` time). A failed reopen retries with backoff until the selection changes. If no resolvers are known the monitor **aborts at start** or drops queries mid-session — there is no fallback resolver anywhere in the code. The transport is plaintext UDP/53, matching Android's own default when Private DNS is off; with Private DNS (DoT) enabled, queries inside the monitor are still sent in plaintext to those resolvers (see `docs/PRIVACY_POLICY.md`).

IOC enrichment happens at flush time: `ScanRepository.logDnsEventsBatch()` calls `IndicatorResolver.resolveDomainRow()` for each event with a match reason to attach the indicator's attribution before writing the `ForensicTimelineEvent` row. The bloom-filter path that runs on the VPN hot path returns a lightweight stub; full metadata lives only in the Room `indicators` table.

### 7.2 Integration with the rule engine

`DnsEvent` records carrying a non-null `reason` field are also written as `ForensicTimelineEvent` rows (source `dns_monitor`, category `ioc_match`). These rows appear on the Timeline and are correlation atoms for live scans (§4.2). A rule with `logsource.service: dns_monitor` evaluates live DNS events and imported intrusion-log DNS events alike, because both are projected to the same field map.

A live scan collects each live event once, from per-service watermarks (`event_watermark`, written in the scan's finishing transaction): live DNS rows by `DnsEvent.id` (the first scan starts at the last 24 h; reading by id means a row the log buffer flushes late, with an older timestamp, is never missed), streamed into the writer session in chunks; usage stats by event time, re-read from 5 minutes before the watermark, with Usage Access checked explicitly (`UsageAccess`). A watermark advances on every committed scan whose collection did not fail, even when that service's rules were capability-skipped; it never moves past the scan start, resets when it is ahead of the clock, and stays put on the disk-full fallback. (Known limit of these rules: if the clock jumps forward, a scan runs, and the clock is then corrected by less than the jump, usage events stamped between the corrected time and the bogus watermark minus 5 minutes are never read.) Usage events are store-only facts (C3): a scan writes and deletes no `usage_stats` row, and a re-read event is the same fact, observed once. One usage collection holds at most `UsageStatsScanner.MAX_EVENTS_PER_SCAN` (20,000) events, oldest first; after a long watermark gap the watermark stops at the last event read and the following scans continue from there, so nothing is dropped and no scan loads everything Android keeps at once. (Known limit: the watermark only advances past events read, so 20,000 collapsed events inside one 5-minute re-read window would stall it — over 2,000 apps active in one minute.) Because a stored DNS event is never evaluated again by `append`, each live scan also runs a **late-IOC re-check**: the `dns_monitor` rules re-evaluate the stored live DNS facts of the trailing 24 h (only facts a `COMPLETE` live scan observed, so never the running scan's own facts and never an imported one) through `Session.evaluateStored`. A hit carries `recordId` = the stored fact and `ordinal = -1`, and is kept only when no visible finding for the same `(ruleId, recordId)` exists, so a domain that became an IOC after it was queried fires once.

### 7.3 Strictly optional; user-consent required

The VPN tunnel cannot be pre-granted. Android requires the user to accept a system-level VPN permission dialog on first start. If the user declines, or if the permission is revoked later, the tunnel is not established and DNS monitoring silently produces no events. The rest of AndroDR (app scanning, device audit, bug-report analysis) works normally without the DNS monitor active.

### 7.4 Why DNS-only

Full IP-level packet filtering was evaluated and parked. The reasons:

- **TLS SNI inspection** would be needed for meaningful HTTPS-level detection, which conflicts with privacy-by-design: it requires decrypting or interfering with encrypted traffic that is not AndroDR's.
- **DNS-level matching covers the majority of observed mobile C2 patterns.** Stalkerware and mercenary spyware consistently use distinct C2 domains; a domain blocklist catches these reliably without packet inspection.
- **Broader filtering materially expands the review burden.** IP-level filtering would require AndroDR to make allow/deny decisions for all traffic, raising the risk of false-positive network breaks.

The offline intrusion-log import (§8.5) puts destination IPs and ports on the timeline, but it changes none of the above: there is no interception, no allow/deny, and no capture-scope change — it reads logs the platform already wrote.

The formal architecture decision entry is in Chapter 11.

---

## 8. Bug-report analysis

### 8.1 What Android bug reports contain

An Android bug report is a ZIP file generated by the OS (`adb bugreport`) or triggered from developer options. It contains the full `dumpstate.txt` — a concatenation of dozens of `dumpsys` service outputs — along with native tombstones, battery stats, process lists, and system property snapshots. This material covers forensic signal that is not reachable through normal runtime APIs: historical package install timestamps, past accessibility service registrations, historical battery drain events linked to wakelocks, ADB trusted key fingerprints, and crash tombstones. AndroDR accepts a user-provided bug-report ZIP and runs it through a structured analysis pipeline.

### 8.2 Parser modules

The `scanner/bugreport/` package contains one parser module per dumpsys section or signal type:

| Module | Dumpsys section / source | Output type |
|---|---|---|
| `AccessibilityModule` | `accessibility` | accessibility service records |
| `ActivityModule` | `activity` | activity manager state |
| `AdbKeysModule` | `adb_keys` / raw ZIP | trusted ADB key fingerprints |
| `AppOpsModule` | `appops` | app-op grant records |
| `BatteryDailyModule` | `batterystats` | `BatteryDailyEvent` — per-app daily battery usage |
| `DbInfoModule` | `dbinfo` | `DatabasePathObservation` — database file paths by package |
| `InstallTimeModule` | `package` | `PackageInstallHistoryEntry` — historical install timestamps |
| `PlatformCompatModule` | `platform_compat` | `PlatformCompatChange` — compat-framework overrides |
| `ReceiverModule` | `package` | broadcast receiver registrations |
| `DumpsysSectionParser` | (all) | raw section extraction utility |
| `GetpropParser` | `SYSTEM PROPERTIES` | `SystemPropertySnapshot` + device identity |
| `TombstoneParser` | `tombstone` | `TombstoneEvent` — native crash tombstones |
| `WakelockParser` | `power` | `WakelockAcquisition` — partial-wakelock history |

`BugreportModule` is the common interface; each module declares `targetSections` (the dumpsys service names it needs) and implements `analyze()` (section-targeted) or `analyzeRaw()` (raw ZIP entries). The coordinator is `BugReportAnalyzer`.

### 8.3 Analysis pipeline

The pipeline runs in six ordered stages:

1. **Accept.** The user selects a bug-report ZIP via the Android file picker. AndroDR receives a `Uri`; it never auto-captures or auto-processes bug reports.

2. **Parse.** `BugReportAnalyzer.analyze()` opens the ZIP twice: a pre-pass extracts the `SYSTEM PROPERTIES` section to derive the source device identity (manufacturer and brand via `GetpropParser`), which is needed for OEM-prefix filtering. The main pass calls `DumpsysSectionParser.extractSections()` to carve out the sections each module declared, then runs every module in turn.

3. **Emit telemetry.** Each module returns a `ModuleResult` carrying a list of typed telemetry records (as `Map<String, Any?>`) tagged with a `telemetryService` string, plus typed records. Modules build no Timeline rows (C3 retired `TimelineEvent` and `ModuleResult.timeline`): the import session stores every record as a fact, and the Timeline reads them from the store. `TombstoneParser` and `WakelockParser` produce their own typed records (`TombstoneEvent`, `WakelockAcquisition`). Typed records are folded into one `TypedTelemetry` for the whole analysis, projected to `StoreRecord`s by `BugReportRecordBuilders`, and evaluated and stored through the import's writer session (§5.1). Each module stops at `BugreportModule.MAX_RECORDS_PER_MODULE` (200,000) records and reports the truncation. There is no bug-report-specific detection logic in the evaluator itself.

4. **Match.** `SigmaRuleEngine` evaluates rules whose `logsource.service` matches the telemetry service strings emitted by each module (`accessibility_audit`, `appops_audit`, `receiver_audit`, `adb_audit`, `activity_audit`, `tombstone_parser`, `wakelock_parser`, `battery_daily`, `package_install_history`, `platform_compat`, `db_info`, etc.). Any rule in the bundled or remote rule set can fire against bug-report telemetry without any special-casing.

5. **Display findings.** The bug-report screen shows what was detected, grouped by severity, and links to the Timeline filtered to the import's scan (`timeline?scan=<id>`), which shows the import's finding rows together with the stored event records it observed (§5.6); the scan's report and export carry every stored record.

6. **Discard raw.** The original ZIP is not copied or persisted by AndroDR. The parsed records are stored as facts and observations of the import, and its finding rows and signals are written to `forensic_timeline`, all through the import's writer session. When the user deletes a scan from the history screen, its rows and observations are removed (spec §5.1 Delete).

### 8.4 Privacy handling

Android bug reports are among the most sensitive files a device can produce — they contain process lists, network state, installed-app histories, and system logs from all apps on the device. AndroDR's handling follows a strict "your device, your choice" model: the user explicitly selects the file, it is analyzed locally and immediately, and the raw ZIP is never retained. Sharing a bug-report analysis result follows the same user-initiated share-sheet path as any other export.

### 8.5 Intrusion log import (#342)

Android 16's Advanced Protection → Intrusion Logging writes DNS, connection,
and security events that the user can export from Settings as a ZIP of
per-day `YYYY-MM-DD.txt` JSONL files. There is no app-read API — the logs
are E2E-encrypted and reachable only by user-initiated download — so AndroDR
supports them strictly as an import, through the same accept flow as bug
reports: `ArtifactSniffer` classifies the ZIP by entry names and routes to
`BugReportAnalyzer` (dumpstate entries) or `IntrusionLogAnalyzer` (per-day
entries, top-level or one directory deep).

`IntrusionLogAnalyzer` streams all matching entries as one line sequence,
dedups on the type-shared monotonic `event_id` (first-seen, across files),
counts malformed lines instead of failing, and maps records to typed
telemetry: `dns_event` → `ImportedDnsEvent` (a `DnsEvent` plus the resolved
IPs) evaluated through the existing `dns_monitor` service (existing rules fire unchanged — including on
DNS-over-TLS resolutions the VPN monitor cannot observe), `connect_event` →
`NetworkTelemetry` (`network_monitor`, activated by this feature), and
`security_event` → `SecurityLogEvent` with a tag registry (`SecurityLogTagRegistry`)
(`security_log` service; unknown tags are emitted verbatim as
`unknown_<tag>`). Rules evaluate the complete parsed stream, and every record is
stored as a fact and an observation of the import (C3: no raw event rows and no
row caps). Records reach the import's writer session (§5.1) through
`IntrusionLogRecordBuilders`, each keyed by its source event
(`"$type $eventId $eventTime"`). Finding rows persist as `ForensicTimelineEvent` with
`telemetrySource = INTRUSION_LOG_IMPORT` and `source = "intrusion_log_analysis"`.
Legacy raw rows (`source = "intrusion_log"`) of pre-store imports carry **no**
correlation id: stamping a per-type key like `sec:<tag>` unconditionally would
collapse hundreds of identical events into one meaningless `TimelineClusters`
cluster; the finding↔raw-evidence join is deferred to #352. Re-importing a log
replaces nothing: the store already holds its facts, the new import observes
them again, and the import card reports new facts, already-stored facts and
dropped duplicates. The raw ZIP is never retained.

**One-time cleanup (C3).** At the first launch after the upgrade,
`LegacyEventRowCleanup` (run by `StartupSweep`, after the `signal_member`
backfill) deletes the rows the retired event adapters wrote — chosen by producer
(`source` in a frozen list: `intrusion_log`, `usage_stats`, `appops`,
`battery_daily`, `adb_audit`, `bugreport`), never by category, so live
`package_install` / `device_admin_grant` detected changes stay — in scans whose
`telemetryState` is `STORED` or `PARTIAL_RETENTION`. Pre-store (`NONE`) and
evaluate-only (`FAILED`) scans keep their rows (their only record). Rows a signal
still lists are kept; member refs whose signal row is gone are removed first. It
runs in batches of 200, each one transaction under `ScanLock`, deletes through
`TimelineRowDeleter`, and a failing batch is logged and retried next launch; a
DataStore flag marks it done.

**Relation to D3 (parked IP filtering):** D3 rejected *live VPN-based IP
inspection* (battery, MITM, breakage). This feature is offline import of
logs the platform already wrote — zero battery, no interception, no
allow/deny decisions — and was approved on its own merits; see
`docs/superpowers/specs/2026-08-22-intrusion-log-import-design.md` and
`docs/plans/2026-08-22-cellular-telemetry-tier1-spec.md` §11.

### 8.6 Import job and progress (#490)

Both import kinds (bug reports and intrusion logs) run in `ImportController`, an
app-scoped singleton. It owns the import job and runs one import at a time. Its
state is `Idle`, `Running` (with progress), `Done`, `Failed` or `Cancelled`.
`Done` keeps only a small summary (the scan id, the import card, the artifact
type and, for an intrusion log, its parse counts), never the analysis itself.
`Failed` and `Cancelled` carry the last `Done` as `previous`: nothing of them is
saved, so the screen keeps showing the previous import. The import screen's
ViewModel keeps the storage preflight dialog, hands the chosen file to the
controller and observes its state; it reads the shown import's scan back from
the store by id, so a scan deleted in History since is gone from the screen too
(no card, no findings, no export). Leaving the screen (Back, another tab,
rotation) does not cancel the import; coming back shows its live progress or its
result. There is no foreground service: if Android stops the process, the
import is abandoned and the startup sweep cleans it up, as before. Results are
not restored after process death either: the controller starts `Idle`, so the
screen shows nothing until the next import (the scan itself stays in History).

An import holds the store's writer lock (`ScanLock.withWriter`) for its whole
run, so other scans queue behind it. The Dashboard's "Scan now" and History's
delete follow `ScanLock.writerRunning` and are not offered meanwhile.

While an import runs, the screen shows a progress card: a bar, the records read,
the time elapsed and, once it can be estimated, the time left. Progress is the
compressed bytes read from the file over the file's size. The size lookup gets
3 s; a provider that does not answer leaves the size unknown. When the size is
unknown, or proves too small (more bytes are read than it states), the bar is
indeterminate and no time left is shown. After the read, the card says it is
finishing ("Finishing up…").

Cancel asks for confirmation, then aborts the import's writer session, so
nothing of it is kept and the previous import stays. An accepted cancel turns
the card to "Stopping…" at once (indeterminate, no Cancel) until the import has
unwound; a bug-report read stops at its next section. A cancel is accepted until
the import's commit (`Session.finish`) starts. From then on the card hides
Cancel and the import runs to the end, so an import is either wholly saved or
wholly aborted. See the design spec
(`docs/superpowers/specs/2026-12-07-import-speed-progress-design.md`) for the
progress rules and the measured speed-up.

---

## 9. AI rule-authoring pipeline

AndroDR uses an AI-assisted pipeline — implemented as Claude Code slash-commands under `.claude/commands/`, plus the `update-rules-e2e` workflow under `.claude/workflows/` — to generate and validate SIGMA detection rules from upstream threat-intelligence sources. **External contributors do not need access to this pipeline.** Hand-authored rules following the schema in `third-party/android-sigma-rules/validation/rule-schema.json` go through the same validation gates; see `CONTRIBUTING.md` for the manual path.

### 9.1 Pipeline stages

1. **Ingest.** Feed-specific skills parse upstream threat-intelligence sources into a normalized SIR (Structured Indicator Record) format. Seven feed ingesters exist, invoked individually or as part of the full cycle:
   - `/update-rules-ingest-abusech` — abuse.ch ThreatFox and MalwareBazaar (Android APK hashes, malicious domains)
   - `/update-rules-ingest-stalkerware` — AmnestyTech/stalkerware-indicators GitHub repository
   - `/update-rules-ingest-asb` — Android Security Bulletins (patched CVEs with severity metadata)
   - `/update-rules-ingest-nvd` — NVD/NIST CVE database filtered to Android-relevant entries
   - `/update-rules-ingest-attack` — MITRE ATT&CK Mobile STIX data (technique identifiers and descriptions)
   - `/update-rules-ingest-amnesty` — AmnestyTech/investigations GitHub repository (mercenary spyware campaigns)
   - `/update-rules-ingest-prodaft` — PRODAFT malware-ioc GitHub repository (Android-filtered)

2. **Discover.** `/update-rules-discover` autonomously surfaces threat names from vendor-blog RSS feeds and HTML indices without a user-supplied threat name. It produces a list of candidate names for the research stage.

3. **Research.** `/update-rules-research-threat` takes a named threat (from discovery or from the user) and does targeted web research to fill in any gaps in its SIR — package names, certificate hashes, C2 domains, MITRE technique IDs.

4. **Author.** `/update-rules-author` turns one or more SIRs into candidate SIGMA YAML rules. It applies the bundled rule schema and the current logsource taxonomy to emit rules that the Kotlin engine can evaluate without modification.

5. **Validate.** `/update-rules-validate` runs a six-gate validation pipeline on every candidate rule:
   - Gate 1 — schema validation (`validation/validate-rule.py` in the rules repo, against `rule-schema.json` and the logsource taxonomy)
   - Gate 1.2 — decision-manifest structure
   - Gate 2 — IOC verification (every concrete indicator in the rule is checked against the source SIR)
   - Gate 3 — duplicate/overlap detection against existing rules
   - Gate 4 — dry-run evaluation through the programmatic test harness, against fixture records
   - Gate 5 — LLM self-review (inline, or a separate reviewer agent in the `update-rules-e2e` workflow)

6. **Review.** `/update-rules-review` performs an independent LLM review of the AI-authored rules, checking for detection-logic errors, overly broad conditions, and missing remediation guidance. This is structurally separate from the author agent so that the reviewer cannot be biased by the authoring reasoning trace.

7. **Stage and promote.** Rules land first in staging. Gate-4 harness testing (the test harness run against real telemetry samples) must confirm expected behavior before a rule is promoted to production. Promotion is a manual step; the pipeline does not auto-merge to the rules repository.

### 9.2 Orchestrator

`/update-rules` runs the full cycle end-to-end: ingest all feeds → discover new threats → research → author → validate → review. It is designed for unattended execution and reports a summary of new, updated, and rejected rules when it completes.

### 9.3 Rules repository and submodule

The canonical rules repository is `https://github.com/yasirhamza/android-sigma-rules`. It is vendored into AndroDR as a git submodule at `third-party/android-sigma-rules/`. The submodule pointer is intentionally pinned: rules added upstream by the AI pipeline do NOT automatically affect the built APK. The pointer is bumped only when AndroDR needs upstream schema changes (for example, when the pipeline discovers a schema gap and a new field or logsource service is ratified). Bundling new rules into the APK requires copying the rule YAML into `app/src/main/res/raw/`, adding it to `SigmaRuleEngine.BUNDLED_RULE_IDS`, and bumping the submodule. Devices do not wait for that: they fetch the rules repo's signed main on the 12-hour cycle (§4.3).

---

## 10. Test strategy

### 10.1 Unit tests

`app/src/test/` contains pure JVM tests that cover:
- Rule YAML parsers and the SIGMA rule evaluator
- Telemetry emitters (each emitter's output shape is verified against expected records)
- The IOC resolver and bloom-filter index
- `ReportFormatter` and `ReportExporter` output correctness
- `kotlinx.serialization` round-trips for domain models
- Room DAOs, the telemetry store, writer sessions and the Timeline queries, run under Robolectric against an in-memory database
- Source-scanning build gates and cross-checks named in this document (`PureEmitterContractTest`, `PrivacyBoundaryTest`, `VocabularyGateTest`, `SingleReportPathTest`, `IocLookupDefinitionsCrossCheckTest`, `RuleManifestIntegrityTest`, …)

Run with `./gradlew testDebugUnitTest`.

### 10.2 Instrumentation tests

`app/src/androidTest/` contains the Room migration tests that need a real SQLite (six tests, from `Migration11To12Test` to `Migration18To19Test`). CI runs them on an API 34 emulator (the `instrumented` job).

Run on a connected device or emulator with `./gradlew connectedDebugAndroidTest`.

### 10.3 Schema cross-check

`BundledRulesSchemaCrossCheckTest` is the tripwire for schema drift. It reads `third-party/android-sigma-rules/validation/rule-schema.json` (the submodule copy) and cross-checks it against the modifiers and logsource services that `SigmaRuleParser` actually recognizes. The build fails if parser and schema disagree. Any PR that adds a new modifier or logsource service to the Kotlin engine must also update the JSON schema in the submodule and bump the submodule pointer.

### 10.4 Rule validation gates

AI-generated rules run through the six-gate validation pipeline described in §9.1 step 5. Independently, every pull request to the `android-sigma-rules` repository must pass its `validate.yml` CI (scripted rule, `ioc-data` and manifest checks) before merge; AndroDR's CI is a second guard through the pinned submodule (`RuleManifestIntegrityTest`, `IocDataManifestIntegrityTest`).

### 10.5 UAT persona testing

`/uat-test` evaluates AndroDR output from real user perspectives across three personas: a domestic-violence survivor, an investigative journalist, and an IT administrator. It is run before material UX changes land to catch wording, severity, and guidance issues that unit tests cannot surface.

### 10.6 On-device smoke test

`scripts/smoke-test.sh` boots a headless `Medium_Phone_API_36.1` AVD (API 36, no window, no audio, no snapshot), installs the debug APK (`com.androdr.debug`), launches the app, and scans logcat for crash signals. The script is required before any release build is tagged. It requires `ANDROID_HOME` to be set.

### 10.7 Lint and static analysis

`./gradlew lintDebug detekt` run on every CI build. Lint warnings are treated as errors in release builds. The project uses the default Android Lint configuration; no suppressions are added without a comment explaining the rationale.

---

## 11. Decisions

Short ADR-style entries. Each decision is stated as a one-line claim followed by a rationale paragraph.

### D1. Detection logic in YAML SIGMA rules, not Kotlin code

New detection patterns are added as rule files, not as Kotlin branches. Rules are reviewable as data by contributors who are not Android engineers, portable to any compatible rule engine, and updatable without an app-store release. The Kotlin rule engine is intentionally a pure evaluator with no detection logic of its own.

### D2. IOC data lives in the external rules repository, not bundled in the APK

Threat indicators (package names, certificate hashes, C2 domains, IP ranges) change faster than app-release cadence. Keeping IOC data in the external `android-sigma-rules` repository means new indicators reach users within hours via a background rule-feed refresh rather than weeks via an app-store review cycle.

### D3. DNS-only VPN scope; full IP filtering parked indefinitely

Full IP-level packet inspection was evaluated and rejected. TLS SNI handling would conflict with the privacy-by-design posture (the app would need to intercept and re-sign TLS, acting as a local MITM). DNS matching covers the large majority of mobile C2 traffic, and DNS interception is non-invasive — only the DNS query hostname is inspected, not the payload. Broader IP filtering would also materially expand the review burden and raise the risk of false-positive network breaks for legitimate apps. The offline intrusion-log import (§8.5) does surface destination IPs/ports on the timeline, but it introduces no interception, allow/deny, or capture-scope change — it only reads logs the platform already wrote — so it does not reopen this decision.

### D4. Pure-emitter telemetry/findings contract

Emitters (scanner modules, VPN service, bug-report parsers) produce typed telemetry records and are forbidden from making detection decisions. The rule engine is the sole decision-maker. This separation keeps emitters independently testable, makes the engine deterministic given a fixed rule set, and ensures that detection behavior lives in exactly one place. The contract is statically enforced by `PureEmitterContractTest` ([#136] B1/B2 — source-scanning build gates over the `main` source set); a machine-readable telemetry schema is tracked in [#137].

### D5. SIGMA compatibility where practical

The rule schema tracks SIGMA semantics for `logsource`, `detection`, `condition`, and modifier syntax. Divergences from upstream SIGMA are limited to Android-specific logsource services (e.g. `service: app_scanner`, `service: dns_monitor`) and display metadata fields (`triggered_title`, `safe_title`, `icon`, `evidence_type`, `summary_template`, `guidance`) that have no SIGMA equivalent. This keeps the schema legible to security analysts familiar with SIGMA without requiring them to learn a new DSL.

### D6. No cloud backend

All scanning and rule evaluation happens on the device. Intel updates are plain HTTPS fetches, with no account or API key, from public sources (the `android-sigma-rules` repo, stalkerware-indicators, MVT, HaGeZi, UAD-ng, Plexus, OSV and CISA KEV); these requests carry no user data or device identifiers. Content from the default rules repo is verified against the owner's signature (§4.3). This posture is load-bearing for GDPR and CCPA compliance: there is no personal data processing on any AndroDR-controlled server because there is no AndroDR-controlled server.

### D7. Rule engine capabilities

The rule engine supports the following verified capabilities, derived from `SigmaRuleParser` and `SigmaRuleEvaluator`:

- **Field matching with modifiers:** `contains`, `startswith`, `endswith`, `re` (regex, ReDoS-protected with a 500-character cap, 1-second timeout, and a 256-entry LRU cache), `gte`, `lte`, `gt`, `lt`, `ioc_lookup`. The `all` combiner flips the default any-of quantifier to all-of for a selection.
- **IOC lookups:** the `ioc_lookup` modifier calls a named lookup lambda (e.g. `package_ioc_db`, `domain_ioc_db`, `cert_hash_ioc_db`) registered in the evaluator's `iocLookups` map. Lookup databases are typed and independently updatable. An unregistered or nameless lookup skips the whole rule (fail-closed — see §4.2).
- **Evidence providers:** rules can reference named evidence providers (e.g. CVE lists with campaign attribution) that are injected alongside IOC databases. This allows a rule to surface structured remediation evidence rather than a bare match.
- **Display metadata:** `title`, `severity`, `category`, `evidence_type`, `triggered_title`, `safe_title`, `icon`, `summary_template`, and `guidance` are embedded directly in the rule YAML and surfaced in the UI without any Kotlin changes.
- **Correlation rules:** separate correlation documents (`temporal_ordered`, `temporal`, `event_count`) match sequences, co-occurrences or counts of atom-rule matches over timeline atoms — rows and exact-time facts from any service — within a time window (§4.2).
- **Remote rule feeds:** rules from the default rules repo (signature-verified) and from custom URLs in settings are fetched, parsed, and merged with the bundled set at runtime. Default-repo rules can add rules or replace a bundled rule by id; custom-URL rules can only add new ids.

### Open architecture work

- Machine-readable telemetry schema contract: [#137]
- Intrusion-log finding-to-evidence join (correlation ids for `net:` / `sec:`): [#352]
- Rule-lineage tooling for the rule-author agent: [#139]

[#352]: https://github.com/yasirhamza/AndroDR/issues/352
[#139]: https://github.com/yasirhamza/AndroDR/issues/139

---

## 12. Privacy scan

The privacy scan answers a question the detection pipeline does not ask: which installed apps carry advertising or analytics trackers, and which of them also talk to those trackers' servers. It is a user-facing awareness feature, not a threat detector. It sits beside the detection pipeline (Chapter 4), not inside it. Spec: `docs/superpowers/specs/2026-11-06-privacy-scan-design.md`.

### 12.1 Two facts, one registry

The scan collects two facts per app and joins them on the device against a tracker registry:

- **Code evidence.** The app's distinct Java packages, read from the dex files Android actually loads for it (`DexPackageReader`, driven by `ApkPackageInspector`).
- **Network evidence.** The app's attributed DNS lookups over the last 30 days, from the DNS monitor's log (Chapter 7).

The registry is `ioc-data/trackers.yml` in the rules repository: a mirror of Exodus Privacy's tracker list under ODbL 1.0 (attribution is shown in the UI), produced by `validation/mirror-exodus-trackers.py`. The mirror runs as a step of `/update-rules`, a person approves the whole change from a generated summary, and there is no scheduled refresh. It follows the same delivery rules as the other `ioc-data` files: manifest-verified and fail-closed (`ioc-data.sha256`), refreshed every 12 hours, with a bundled cold-start copy at `res/raw/trackers.yml`. `TrackerRegistry` (in `ioc/`) loads it, lazily and off the main thread. Its state (`RegistryState`, in `privacy/model`) is `LOADING` until the bundled copy is parsed, then `AVAILABLE`, or `UNAVAILABLE` when the bundled copy is unusable and no verified refresh has landed (a later refresh still makes it `AVAILABLE`). Run is disabled unless it is `AVAILABLE`, and only `UNAVAILABLE` is shown as "could not be loaded". The mirror script, the rules-repo validator and the app share one restricted regex grammar.

Exodus does not list every kind of SDK the scan should name. Entries of AndroDR's own (residential-proxy SDKs; Bright SDK is the first, #470) live in the rules repository's `validation/tracker-supplement.yml`, carry ids from 900001, and are appended to `trackers.yml` by the mirror on every run, so the app still reads one file and a refresh cannot lose them. They carry the category `Proxyware` (`TrackerCategory.PROXYWARE`), refused by default; a saved threshold stores the categories known at the time, so a category added later counts as it does by default until the person next saves the threshold. The validator accepts `Proxyware` only on those ids, and the mirror sets aside an Exodus entry that carries that category or the name of one of AndroDR's entries. The details page and the attribution line say which entries are AndroDR's (`ANDRODR_TRACKER_ID_MIN`). Supplement entries are changed by a rules-repo pull request that regenerates the list; `/update-rules` refreshes Exodus's part only. An app version that does not know the category shows such an entry under "Other". A proxyware result is a privacy result like any other: no alert and no security finding. The app scan's `androdr-113` is the security finding for the same SDK, and it sees only manifest-declared components.

Normalisation is applied by the mirror (`mirror-exodus-trackers.py`):

- A class-name signature becomes its package only when that package has at least 3 segments and is not a parent of another signature.
- Broad first-party domains are excluded per signature, so a tracker's network signature cannot match ordinary traffic to the vendor's main site.
- Pattern caps: 4 per tracker, 64 per file.
- An empty Exodus category becomes `Uncategorised`, which the user's threshold refuses by default (owner decision).

The rules-repo validator (`validate_trackers_file` in `validate-ioc-data.py`) re-checks only the result: per-field grammar, first-party host exclusion on domain fields, the pattern caps, the category enum (which includes `Uncategorised`) and a minimum tracker count. It does not re-check the class-name rule (3 segments, not a parent of another signature) or the empty-category mapping; those live only in the mirror. The mirror's real-data regression test (`test_snapshot_normalisation`) pins the class-name rule against the committed Exodus snapshot.

### 12.2 Code-only crossing

Only code evidence makes an app cross the user's threshold. Network-only evidence is listed on the app's row but never counts toward the threshold, because content an app displays (an ad, an embedded page) can cause lookups for domains the app does not itself contain. `PrivacyRanking` (in `privacy/`) implements the threshold, the system-app toggle and the ordering; the Dashboard card and the privacy screen both read it, so they cannot disagree.

### 12.3 Isolation

The privacy scan shares nothing with the detection scan beyond reading its inputs:

- Its own tables: `privacy_*` (Room schema 22; schema 23 adds the detail tables `privacy_code_detail` and `privacy_domain_detail` and `privacy_scan.hasDetails`, see 12.8), plus an index on `DnsEvent` for the per-app queries.
- Its own `Mutex` and the app-wide `@ApplicationScope`. It never takes `ScanLock`, never creates a `ScanResult`, and never appears in History, exports or alerts. It appears in the Timeline only as information entries (12.9), never as detections.
- It emits no telemetry and no findings; its facts live outside the telemetry store (owner ruling). A future rule on tracker categories is its own design cycle.
- The History, Timeline, alert and lock separations above are design statements. `PrivacyBoundaryTest` enforces the source-level rules it asserts: `reporting`, `sigma`, `ui/history`, `ScanWriteRepository` and `data/store` never reference `com.androdr.privacy` or `privacy_`; `privacy` never references `ScanLock` or `ScanResult`; the APK reader and inspector never reference the registry types; `ui/` never imports the registry or the APK readers (`DexPackageReader`, `ApkPackageInspector`); `privacy/model` never imports `ioc`.

Package layering:

```
privacy.model   leaf package: data types only
ioc             depends on privacy.model   (TrackerRegistry)
privacy         depends on ioc, privacy.model   (runner, ranking, readers, correlator, evidence reader)
ui/             may use privacy (runner, ranking, PrivacyEvidenceReader) and privacy.model;
                never DexPackageReader, ApkPackageInspector or ioc.TrackerRegistry
```

Test-enforced directions: `privacy/model` never imports `ioc`, and `ui/` never imports the APK readers or the registry (`ui/` does use `PrivacyEvidenceReader`, which reads stored results, not APKs). The other arrows are convention.

### 12.4 Hostile APKs

Every installed APK is untrusted input, and the scan opens all of them. The reader is written so one bad app costs only that app:

- Byte caps count inflated bytes, not compressed sizes. There is one byte budget and one deadline per app, and the reader itself checks both.
- A compressed-size gate rejects an entry before inflation starts.
- Descriptor decoding is bounded.
- Each dex is isolated: a malformed dex costs only that dex, and the app is reported as partly inspected.
- The package cap applies while parsing, not after, so a dex with tens of thousands of packages cannot exhaust memory first.
- The runner catches `Throwable` per app, and the whole scan body is also guarded, so no input can leave the scan stuck in a running state. Only `OutOfMemoryError` and `StackOverflowError` are recorded as "resource limit"; anything else is "could not read".
- An app that declares code (`FLAG_HAS_CODE`) but has no `classes.dex` in any of its APKs (a system app whose dex was moved into `oat/` as an odex) is "could not inspect: code stored outside the APK", never "none of the trackers were found". A package with no code at all, such as a resource overlay, is inspected with an empty result. Because `android:hasCode` defaults to true, most resource-only system packages (`*_auto_generated_rro_*`, `*-res`, Safety Center Resources) also declare code they don't have. A system app running from the read-only system image (`FLAG_SYSTEM` without `FLAG_UPDATED_SYSTEM_APP`), with no dex in the APK and a folder that can be listed and holds no `oat` entry, therefore counts as code-less and is inspected with an empty result (#452). Every other case keeps "code stored outside the APK": a folder that can't be listed, a user app, or a system-app update in `/data/app`. A user app could leave out `classes.dex` and load its code another way.

### 12.5 Hostile DNS logs

The DNS log is also attacker-influenced, since any app can issue lookups for any name:

- Matching happens before counting, so only registry-matching domains are tallied.
- Pages are fetched per app, with per-app quotas, rather than loading the log whole.
- The network step has its own deadline and is isolated from the code step. Its outcome is recorded as `networkStatus`: `COMPLETE`, `TRUNCATED` or `FAILED`. A `FAILED` step hides the coverage line instead of reporting a misleading empty result.
- The per-app quotas mean a flood can hide only the flooding app's own network evidence. The deadline is different: it is shared by the whole network step (checked before each page, every 64 domains within a page, and before each count). A flood that uses it up leaves later apps' network evidence unread, so the step is `TRUNCATED` and the screen says network evidence is incomplete. Code evidence is never affected.
- Accepted residual: a single (app, domain) pair flooded with millions of rows makes one count query slow. A per-app row cap on the DNS log is a follow-up.

### 12.6 Background evidence

Telling whether a lookup happened while the app was in use needs usage access. Without it the scan still runs and each network evidence line reads "background use unknown" instead of a background count.

- There is no system-app filter and no event cap on the usage read.
- Foreground state is tracked per activity class, so split-screen apps with two visible activities are handled.
- Device shutdown and startup events reset the state and close open intervals; foreground intervals fail closed (package-first pause inference only).
- Lookups outside the window usage stats cover are labelled "unknown", never "background".

### 12.7 Stated limits

The UI states what the scan cannot see:

- Obfuscation: renamed or stripped packages hide code evidence.
- Code loaded at runtime is not in the dex files Android loads at install.
- Encrypted DNS, and tracking reported through Play services, are invisible to the DNS log.
- Broad first-party domains are excluded from network signatures, so some real tracker traffic goes uncounted.
- First-party tracking (an app tracking its own users with its own code) is not a registry match.

### 12.8 Evidence details

Every tracker listed for an app opens a details screen (`PrivacyEvidenceScreen`, route `privacy/evidence/{packageName}/{trackerId}`) that shows what the scan matched: each list signature, the app's code packages under it, and each looked-up domain with its own counts. Spec: `docs/superpowers/specs/2026-11-10-privacy-details-timeline-pipeline-design.md`, section 4.

- **Recorded at scan time, not recomputed.** The scan writes the detail as it matches, into `privacy_code_detail` (one row per matched code signature) and `privacy_domain_detail` (one row per counted domain and owning tracker). The rows belong to their scan: a newer completed scan and "Delete privacy results" delete them with the rest of the scan's rows, and they are never exported or read by reports, rules, History or the telemetry store. `privacy_scan.hasDetails` tells a result made before schema 23 (shown as "Run a new privacy scan to record the matching packages and domains.") from one where nothing was recorded.
- **One traversal.** `TrackerSet.matchPackagesDetailed` / `matchDomainDetailed` and the plain `matchPackages` / `matchDomain` are built on one private traversal per evidence kind, and the runner takes an app's trackers and their detail from one call, so the details cannot disagree with the finding (`TrackerSetDetailCrossCheckTest` checks this on the real list). The correlator's per-domain detail (`Correlation.domains`) is the parts each total is summed from.
- **Totals stay authoritative.** Ranking, counts and the threshold read only `privacy_tracker_evidence`; nothing reads the detail tables except the details view.
- **Bounded.** At most 200 package names per app and tracker (shared across its signatures) and 2,000 per app, each name cut to 254 characters with a visible "…"; the true number always kept. Domains are bounded by the correlator's existing quotas, and only counted domains are stored, as recorded in the DNS log. A domain's background count is a number only where the scan timed it; elsewhere it is unknown, never zero.
- **Read on open.** `PrivacyEvidenceReader` (in `privacy/`) loads one app and tracker of the latest completed scan when the screen opens; the lists never load detail. Tapping a domain reads its 50 newest lookups from the DNS log as it is then (`DnsEventDao.recentLookupTimes`, by the recorded spelling), labelled as such. The UI reaches the DNS log for this view only through the reader.
- **Untrusted text.** Package names, domains and signatures reach the screen through `displaySafe`.

### 12.9 Timeline entries

A completed privacy scan appears in the Timeline as a scan of its own (spec 2026-11-10 §5): one entry for the scan and one per user-installed app with a tracker found in code (`PrivacyTimelineRows`). They are information, not detections.

- **Marked by source.** `telemetrySource = PRIVACY_SCAN`, scan reference `-1`, no rule, no level, categories `privacy_scan` / `privacy_app`. No security scan, import, stored record or finding carries that source (`PrivacyScanSourceTest` pins where it may be named); reporting, History and the deletion audit refuse it.
- **Same lifetime as the results.** `PrivacyScanRunner` writes them (`PrivacyTimelineWriter`) in the Room transaction that completes the scan and deletes the previous results; "Delete privacy results" removes them in the same transaction as the results. Only `TimelineRowDeleter.privacyRows` deletes them: the 30-day prune (live-scan rows only), a security scan's delete (by scan id) and History's "Clear all" (excludes the source) leave them. No `ScanLock`: they belong to no security scan and pin no fact.
- **Readers.** Shown, searched (app name in the text, package) and filtered like any entry, and by the Source filter "Privacy scan"; "By scan" shows the privacy scan's header by its date (added in `TimelineViewModel`, narrowing by source). Never in "Findings only" or the severity filters (no rule, no level), never linked evidence, never a correlation input (atoms read live-scan rows or a security scan's own rows). Exports read with `TimelineFilter.exportable`, which leaves them out in SQL, as does the STIX read (`visibleAfter`); an export left with nothing says so. The details sheet's "Open in privacy results" opens `privacy?pkg=`.

---

## Glossary

These definitions are the contract for telemetry-store vocabulary. `VocabularyGateTest` fails the build if the retired phrases listed below, or a bug-report `TimelineEvent` class, reappear in main code, string resources or these docs, or if a term below is removed.

| Term | Definition |
|---|---|
| **Telemetry record** | A typed fact an emitter produced, exactly as produced, before any rule saw it. Source-agnostic; provenance belongs to the observation. Every record is one of two time-shapes, decided per record (spec §4.3). |
| **Snapshot record** | State observed *at scan time*: app inventory, live app-ops grants, receivers, processes, accessibility services, file-artifact checks, device posture, system properties, database-path observations, platform-compat changes, ADB trusted keys, and any record whose service declares no event-time field or whose value for it is absent. |
| **Event record** | Something that happened at a time *T* the record carries: usage transitions, DNS queries, connections, security-log events, tombstones, wakelock acquisitions, package install history, bug-report app-ops accesses, battery-daily package events. An event's time has a precision (`exact` or `day`). |
| **Fact** | One distinct telemetry record, stored once however many scans or imports observed it (spec §5.1). |
| **Observation** | One scan's or import's sighting of a fact, at a position in that scan's emitted list. Provenance and capture time belong to the observation. |
| **Timeline event** | A timestamped row on the forensic timeline. Comes from (a) every event fact, read in place — never copied; (b) every triggered finding; (c) correlation signals; (d) detected changes (first-seen install, first-seen device-admin grant, live DNS IOC match, alert closure). **Snapshot records never become timeline events.** |
| **Finding** | Rule output in one scan (`Finding`), referencing the observation it matched. A finding on an event record belongs to an **alert**; every other finding — on a snapshot record, or a correlation finding — is a **state finding**. |
| **Alert** | The lasting record of an incident: opened by the first finding with its identity, kept across scans, closed only by a person (spec §5.4). |
| **Provenance** | Where an observation came from: `TelemetrySource` (`LIVE_SCAN`, `BUGREPORT_IMPORT`, `INTRUSION_LOG_IMPORT`). It is not a kind of telemetry. A fourth value, `PRIVACY_SCAN`, marks only the privacy scan's Timeline entries, never an observation (§12.9). |
| **Watermark** | Per live event service, the position up to which live events have been collected. The next scan collects from it. |

**Retired phrases.** Two phrases are retired, plus one class.

- The phrase that prefixed "telemetry" with "raw" is retired: every telemetry record is raw by definition. The `raw_fact`/`judgment` grading lives at the field level in the taxonomy.
- The phrase that prefixed "telemetry" with "informational" is retired: the UI switch meant "timeline events not referenced by a finding" and says so.
- The bug-report `TimelineEvent` class, a source-shaped, untyped row, is retired.

Field-level naming keeps the taxonomy's `snake_case`.
