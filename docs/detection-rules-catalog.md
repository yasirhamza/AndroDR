# AndroDR Detection Rules Catalog

Every detection rule that ships in AndroDR 1.0.0, generated from the bundled
rule YAMLs (`app/src/main/res/raw/sigma_androdr_*.yml`). Rules are SIGMA-style
YAML evaluated by the rule engine; the authoritative copies live in the
`android-sigma-rules` repo (`third-party/android-sigma-rules/`), whose signed
`rules.sha256` manifest lists what the app loads remotely.

Each entry shows status, level, category and logsource service, whether the
rule is in the remote rule list (`rules.txt`) or bundled only, a description
taken from the rule, and its detection block (abbreviated). The rule YAML is the
source of truth for remediation text, display metadata and references.

Status values: `production` or `experimental` (as declared in the rule).
Placeholder rules marked **disabled** carry `enabled: false` and do not fire.

---

## Rule categories and severity caps

Every rule declares a required `category:` field. The category determines the maximum severity a finding from that rule can carry, enforced by `SigmaRuleEngine` at evaluation time. This is a load-bearing architectural decision — see refactor issue **#84** and spec `docs/superpowers/specs/2026-04-09-unified-telemetry-findings-refactor-design.md`.

**Two categories:**

- **`incident`** — evidence that *something happened* or is actively happening: an IOC matched, an app with surveillance permissions is installed, a spyware file artifact exists, an app is impersonating another. Attribution to a specific app/event/actor. **Uncapped** — may be LOW, MEDIUM, HIGH, or CRITICAL depending on rule-declared `severity:`.

- **`device_posture`** — a *condition* that enables future compromise but is not itself an incident: bootloader unlocked, no screen lock, ADB enabled, outdated security patch, exploitable CVE present. Not attributable to an active actor. **Capped at MEDIUM** regardless of declared severity. The engine clamps `finding.level = min(declared, MEDIUM)` for any rule in this category.

**Why the cap:** if every weak configuration is red, nothing is. Posture issues must not out-shout actual intrusions in the UI or report summary. A bootloader-unlocked device with no active threats is a MEDIUM risk. A bootloader-unlocked device *and* a Pegasus IOC match is CRITICAL — the incident leg promotes the combined finding via correlation rules (see below).

**Correlation rule propagation:** correlation rules inherit their category from their member rules. If *any* member is `incident`, the correlation is `incident` and uncapped. If *all* members are `device_posture`, the correlation is `device_posture` and capped. This means "bootloader unlocked + known-bad domain contacted within 24h" goes to HIGH/CRITICAL because the domain IOC leg is incident-category, even though the bootloader leg alone would be MEDIUM.

**Categorization principle:** category reflects the *nature* of the event (something happened vs. a condition exists), not the severity. A low-severity incident is still an incident. A CVE being exploitable is still posture even if the CVE is critical.

**Build-time enforcement:** a unit test enumerates all bundled rules, finds every `category: device_posture` rule, and asserts that even with worst-case evidence the rule cannot produce a finding above MEDIUM. Rule authors who try to ship a CRITICAL device_posture rule will fail CI.

---
## Category: IOC matching

### ANDRODR-001: Package name matches threat database
status: production | level: critical | category: incident | service: app_scanner | remote list

Package name found in known-bad package IOC database. System apps with dual-use package names (e.g., com.android.updater on Xiaomi) are excluded -- real implants masquerading as system components are sideloaded, not pre-installed.

```yaml
detection:
  selection: {package_name|ioc_lookup: package_ioc_db}
  filter_system_app: {is_system_app: true}
  condition: selection and not filter_system_app
```

### ANDRODR-002: APK signed with known bad certificate
status: production | level: critical | category: incident | service: app_scanner | remote list

APK signing certificate hash matches a known threat certificate.

```yaml
detection:
  selection_sha256: {cert_hash|ioc_lookup: cert_hash_ioc_db}
  selection_sha1: {cert_hash_sha1|ioc_lookup: cert_hash_ioc_db}
  condition: selection_sha256 or selection_sha1
```

### ANDRODR-003: DNS query to known C2 domain
status: production | level: critical | category: incident | service: dns_monitor | remote list

DNS query matched a domain on the threat list: a malware or spyware command-and-control server, a data-broker SDK endpoint, or a residential-proxy SDK endpoint. The matched entry names which.

```yaml
detection:
  selection: {domain|ioc_lookup: domain_ioc_db}
  condition: selection
```

### ANDRODR-004: APK file hash matches known malware
status: production | level: critical | category: incident | service: app_scanner | remote list

The APK file hash (SHA-256) matches a known malware sample in threat intelligence databases (MalwareBazaar).

```yaml
detection:
  selection: {apk_hash|ioc_lookup: apk_hash_ioc_db}
  condition: selection
```


## Category: App behavioral heuristics

### ANDRODR-010: App installed from untrusted source
status: production | level: medium | category: incident | service: app_scanner | remote list

App was not installed via a trusted app store.

```yaml
detection:
  selection: {is_system_app: false, is_known_oem_app: false}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not store_installed and not filter_known_good
```

### ANDRODR-011: Sideloaded app with surveillance permission cluster
status: production | level: high | category: incident | service: app_scanner | remote list

Sideloaded app holds multiple surveillance-capable permissions.

```yaml
detection:
  selection: {is_system_app: false, is_known_oem_app: false, surveillance_permission_count|gte: 2}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db, installer|ioc_lookup: trusted_installer_db}
  condition: selection and not store_installed and not filter_known_good
```

### ANDRODR-012: Sideloaded app with accessibility service
status: production | level: high | category: incident | service: app_scanner | remote list

Sideloaded app registers an AccessibilityService, enabling screen reading and keylogging.

```yaml
detection:
  selection: {is_system_app: false, is_known_oem_app: false, has_accessibility_service: true}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not store_installed and not filter_known_good
```

### ANDRODR-013: Sideloaded app with device administrator
status: production | level: high | category: incident | service: app_scanner | remote list

Sideloaded app registers a DeviceAdminReceiver, preventing uninstallation.

```yaml
detection:
  selection: {is_system_app: false, is_known_oem_app: false, has_device_admin: true}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not store_installed and not filter_known_good
```

### ANDRODR-014: Sideloaded app impersonating a well-known app
status: production | level: high | category: incident | service: app_scanner | remote list

Package name matches a known legitimate app but was installed from an untrusted source.

```yaml
detection:
  selection: {is_system_app: false, is_known_oem_app: false, known_app_category: USER_APP}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  condition: selection and not store_installed
```

### ANDRODR-015: Unrecognized system app
status: production | level: low | category: incident | service: app_scanner | remote list

Pre-installed system app that does not match any known OEM/AOSP/Google package in the known-good database.

```yaml
detection:
  selection: {is_system_app: true, is_known_oem_app: false}
  condition: selection
```

### ANDRODR-016: Sideloaded app with system-impersonating name
status: production | level: high | category: incident | service: app_scanner | remote list

Sideloaded app uses a display name that mimics system components.

```yaml
detection:
  selection_untrusted: {is_system_app: false, is_known_oem_app: false}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  selection_name:
    app_name|contains: [System, Google, Android, Samsung, Settings]
  condition: selection_untrusted and not store_installed and selection_name
```

### ANDRODR-017: Sideloaded app with accessibility service AND surveillance permissions
status: experimental | level: critical | category: incident | service: app_scanner | remote list

Combines screen reading capability with surveillance permissions -- a hallmark of stalkerware.

```yaml
detection:
  selection: {is_system_app: false, is_known_oem_app: false, has_accessibility_service: true, surveillance_permission_count|gte: 2}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not store_installed and not filter_known_good
```


## Category: File and artifact detection

### ANDRODR-020: Known spyware file artifact found
status: production | level: critical | category: incident | service: file_scanner | remote list

A file at a known spyware artifact path was found on the device. This may indicate a current or past compromise by commercial spyware.

```yaml
detection:
  selection: {file_exists: true}
  condition: selection
```

### ANDRODR-108: Mercenary spyware artifacts at Cytrox Predator drop paths
status: experimental | level: critical | category: incident | service: file_scanner | remote list

A file exists at a path Amnesty International forensics tie to the Cytrox Predator mercenary-spyware ecosystem: the payload directory /data/local/tmp/wd and its fs.db payload file were documented by the December 2021 Egypt investigation (dissidents targeted with Predator alongside Pegasus), and /data/local/tmp/dropbox was the implant drop artifact of the March 2023 Android campaign Amnesty documented with Google TAG.

```yaml
detection:
  selection:
    file_exists: true
    file_path: [/data/local/tmp/wd, /data/local/tmp/wd/fs.db, /data/local/tmp/dropbox]
  condition: selection
```


## Category: Device posture

### ANDRODR-040: USB Debugging enabled
status: production | level: medium | category: device_posture | service: device_auditor | remote list



```yaml
detection:
  selection: {adb_enabled: true}
  condition: selection
```

### ANDRODR-041: Developer Options enabled
status: production | level: medium | category: device_posture | service: device_auditor | remote list



```yaml
detection:
  selection: {dev_options_enabled: true}
  condition: selection
```

### ANDRODR-042: Install from Unknown Sources allowed
status: production | level: medium | category: device_posture | service: device_auditor | remote list



```yaml
detection:
  selection: {unknown_sources_enabled: true}
  condition: selection
```

### ANDRODR-043: No screen lock configured
status: production | level: medium | category: device_posture | service: device_auditor | remote list



```yaml
detection:
  selection: {screen_lock_enabled: false}
  condition: selection
```

### ANDRODR-044: Security patch more than 90 days old
status: production | level: medium | category: device_posture | service: device_auditor | remote list



```yaml
detection:
  selection: {patch_age_days|gte: 90}
  condition: selection
```

### ANDRODR-045: Bootloader unlocked
status: production | level: medium | category: device_posture | service: device_auditor | remote list



```yaml
detection:
  selection: {bootloader_unlocked: true}
  condition: selection
```

### ANDRODR-046: Wireless ADB enabled
status: production | level: medium | category: device_posture | service: device_auditor | remote list



```yaml
detection:
  selection: {wifi_adb_enabled: true}
  condition: selection
```

### ANDRODR-047: Device vulnerable to known exploited CVE
status: production | level: medium | category: device_posture | service: device_auditor | remote list

Device security patch level leaves it exposed to CVEs in the CISA Known Exploited Vulnerabilities catalog.

```yaml
detection:
  selection: {unpatched_cve_count|gte: 1}
  condition: selection
```

### ANDRODR-048: CVE exploited by Pegasus spyware
status: production | level: medium | category: device_posture | service: device_auditor | remote list

Device has unpatched CVEs attributed to NSO Group's Pegasus mercenary spyware on Android. CVE-2019-2215 ("Bad Binder", Android kernel binder use-after-free) — Google Project Zero/TAG received information that NSO held a 0-day exploit for it in a Pegasus install chain, and Google TAG's "Buying Spying" report lists it in NSO Group's known-0-day row (also reused by other vendors).

```yaml
detection:
  selection:
    unpatched_cve_id|contains: [CVE-2019-2215, CVE-2023-7024]
  condition: selection
```

### ANDRODR-049: CVE exploited by Predator spyware
status: production | level: medium | category: device_posture | service: device_auditor | remote list

Device has unpatched CVEs known to be exploited by Intellexa's Predator mercenary spyware.

```yaml
detection:
  selection:
    unpatched_cve_id|contains: [CVE-2023-4211, CVE-2023-33106, CVE-2023-33107]
  condition: selection
```

### ANDRODR-050: CVE exploited by Graphite spyware
status: production | level: medium | category: device_posture | service: device_auditor | remote list

Device has unpatched CVEs known to be exploited by Paragon's Graphite mercenary spyware.

```yaml
detection:
  selection:
    unpatched_cve_id|contains: [CVE-2024-31320, CVE-2024-29748]
  condition: selection
```

### ANDRODR-051: CVE exploited by Cellebrite UFED
status: experimental | level: medium | category: device_posture | service: device_auditor | remote list

Device has unpatched CVEs known to be exploited by Cellebrite's UFED forensic extraction tool. These vulnerabilities were used to unlock and extract data from phones belonging to Serbian journalists and activists, as documented by Amnesty International in December 2024.

```yaml
detection:
  selection:
    unpatched_cve_id|contains: [CVE-2024-53104, CVE-2024-53197, CVE-2024-50302]
  condition: selection
```

### ANDRODR-052: CVE exploited by LANDFALL spyware
status: experimental | level: medium | category: device_posture | service: device_auditor | remote list

Device has unpatched CVEs known to be exploited by LANDFALL, a commercial-grade Android spyware family active since at least July 2024 against Samsung Galaxy S22/S23/S24, Z Fold4, and Z Flip4 users in Iraq, Iran, Turkey, and Morocco. Delivered via a malformed DNG image over WhatsApp.

```yaml
detection:
  selection:
    unpatched_cve_id|contains: [CVE-2025-21042, CVE-2025-21043]
  condition: selection
```

### ANDRODR-114: Threat intelligence could not be verified
status: production | level: medium | category: device_posture | service: device_auditor | remote list

A critical threat-intelligence feed (SIGMA rules or curated IOCs) has failed verification against the signed release for at least an hour of repeated refreshes, or has failed to update in any way for 36 hours of repeated refreshes. Detection coverage may be out of date, or the update channel may be tampered with. One hour covers the few minutes of per-file CDN skew after every legitimate publish; 36 hours is three missed 12-hour refresh cycles.

```yaml
detection:
  integrity_failure: {intel_integrity_failure_ms|gte: 3600000}
  critical_failure: {intel_critical_failure_ms|gte: 129600000}
  condition: integrity_failure or critical_failure
```


## Category: Other telemetry and campaign rules

### ANDRODR-060: Non-system app with active accessibility service
status: production | level: medium | category: incident | service: accessibility_audit | remote list

A non-system app has an accessibility service currently enabled. Many legitimate apps (password managers, security tools) use accessibility services. Investigate if the app is unexpected.

```yaml
detection:
  selection: {is_system_app: false, is_enabled: true}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not filter_known_good
```

### ANDRODR-061: App registered for SMS broadcasts
status: production | level: informational | category: incident | service: receiver_audit | remote list

A non-system app is registered to receive SMS broadcasts. Many legitimate apps register for this via SDKs (Firebase Auth, Braze) for OTP verification. Informational -- only significant when combined with other indicators.

```yaml
detection:
  selection: {intent_action: android.provider.Telephony.SMS_RECEIVED, is_system_app: false}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not filter_known_good
```

### ANDRODR-062: App registered for phone call broadcasts
status: production | level: informational | category: incident | service: receiver_audit | remote list

A non-system app is registered for PHONE_STATE or NEW_OUTGOING_CALL broadcasts. Many legitimate apps register for these. Informational -- only significant when combined with other indicators.

```yaml
detection:
  selection_phone_state: {intent_action: android.intent.action.PHONE_STATE, is_system_app: false}
  selection_outgoing_call: {intent_action: android.intent.action.NEW_OUTGOING_CALL, is_system_app: false}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection_phone_state and not filter_known_good or selection_outgoing_call and not filter_known_good
```

### ANDRODR-063: Non-system app accessed microphone
status: production | level: medium | category: incident | service: appops_audit | remote list

A non-system app has used the microphone (RECORD_AUDIO). Expected for phone, messaging, and voice assistant apps. Review if the app is unexpected.

```yaml
detection:
  selection: {operation: 'android:record_audio', is_system_app: false}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not filter_known_good
```

### ANDRODR-064: Non-system app accessed camera
status: production | level: medium | category: incident | service: appops_audit | remote list

A non-system app has used the camera. Expected for camera, messaging, and social media apps. Review if the app is unexpected.

```yaml
detection:
  selection: {operation: 'android:camera', is_system_app: false}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not filter_known_good
```

### ANDRODR-065: App can install packages from unknown sources
status: production | level: medium | category: incident | service: appops_audit | remote list

A non-system app has REQUEST_INSTALL_PACKAGES permission, allowing it to install APKs. Some legitimate apps (file managers, app stores) require this.

```yaml
detection:
  selection: {operation: 'android:request_install_packages', is_system_app: false}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not filter_known_good
```

### ANDRODR-066: Sideloaded app registered for boot-completed broadcast
status: experimental | level: low | category: incident | service: app_scanner | remote list

A sideloaded (non-store, non-OEM) app is registered to start automatically when the device boots. A boot receiver alone is ubiquitous in legitimate apps and carries near-zero signal — the original receiver_audit shape of this rule flagged six store-installed apps on a clean device (#331) — so this rule fires only when the persistence mechanism co-occurs with a sideload signal. Malware and stalkerware commonly register for BOOT_COMPLETED to survive reboots after being installed outside any store.

```yaml
detection:
  selection: {has_boot_receiver: true, is_system_app: false}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not store_installed and not filter_known_good
```

### ANDRODR-067: Sideloaded app with notification listener
status: production | level: high | category: incident | service: app_scanner | remote list

A sideloaded app declares a NotificationListenerService, which lets it read all notifications including OTP codes, banking alerts, and 2FA messages. Banking trojans (Cerberus, Anubis, SharkBot) commonly use this to steal one-time passwords.

```yaml
detection:
  selection: {service_permissions|contains: BIND_NOTIFICATION_LISTENER_SERVICE, is_sideloaded: true}
  condition: selection
```

### ANDRODR-068: Non-system app with no launcher icon
status: production | level: high | category: incident | service: app_scanner | remote list

A non-system app has no launcher icon, making it invisible on the home screen. Stalkerware (mSpy, FlexiSPY, TheTruthSpy) commonly hides its launcher icon to avoid detection by the device owner.

```yaml
detection:
  selection: {has_launcher_activity: false, is_system_app: false, is_known_oem_app: false}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  filter_trusted_store: {installer|ioc_lookup: trusted_installer_db}
  condition: selection and not filter_known_good and not filter_trusted_store
```

### ANDRODR-069: Sideloaded app with screen overlay permission
status: experimental | level: medium | category: incident | service: app_scanner | remote list

A sideloaded app requests SYSTEM_ALERT_WINDOW permission, which allows it to draw overlays on top of other apps. Banking trojans use this to display fake login screens over legitimate banking apps to steal credentials (credential overlay attacks).

```yaml
detection:
  selection: {is_system_app: false, is_known_oem_app: false, permissions|contains: SYSTEM_ALERT_WINDOW}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not store_installed and not filter_known_good
```

### ANDRODR-070: DNS query to dynamic DNS provider
status: experimental | level: medium | category: incident | service: dns_monitor | remote list

A DNS query was made to a known dynamic DNS (DDNS) provider. Mobile malware families including FluBot, Anubis, and Cerberus use DDNS domains for command-and-control infrastructure because they are free, anonymous, and easily rotated. Legitimate use is uncommon on mobile devices.

```yaml
detection:
  selection:
    domain|endswith: [.duckdns.org, .no-ip.com, .no-ip.org, .no-ip.biz, .dynu.com, .dynu.net, .ddns.net,
      .hopto.org, .zapto.org, .sytes.net, .serveftp.com, .servegame.com, .servehttp.com, .redirectme.net,
      .bounceme.net, .myftp.biz, .myftp.org, .myvnc.com, .freedns.org, .afraid.org, .chickenkiller.com,
      .mooo.com]
  condition: selection
```

### ANDRODR-071: Process crash loop indicating anti-forensics or failed exploitation
status: experimental | level: medium | category: incident | service: tombstone_parser | remote list

Tombstone events observed in the bugreport. Multiple crashes for the same package within a short window can indicate anti-forensics behavior (deliberate crashes to corrupt state) or failed exploit attempts that consistently crash the target process. Legitimate crash loops do happen during development or OOM conditions — this rule fires at MEDIUM severity to prompt review, not automatic escalation.

```yaml
detection:
  selection: {source|contains: BUGREPORT}
  condition: selection
```

### ANDRODR-072: Persistent wakelock indicating always-on surveillance
status: experimental | level: low | category: incident | service: wakelock_parser | **disabled (placeholder)** | remote list

An app holding wakelocks persistently can indicate stalkerware behavior. This rule ships disabled by default pending UAT threshold calibration because the heuristic tends to false-positive on fitness apps, navigation, and legitimate background services. See issue #87 for calibration tracking.

```yaml
detection:
  selection: {source|contains: BUGREPORT}
  condition: selection
```

### ANDRODR-073: Battery daily event pattern requires further rules
status: experimental | level: low | category: incident | service: battery_daily | **disabled (placeholder)** | remote list

Placeholder: BatteryDailyEvent telemetry reaches the rule engine via evaluateBatteryDaily(). Detection logic TBD by #87 follow-ups.

```yaml
detection:
  selection: {source|contains: BUGREPORT}
  condition: selection
```

### ANDRODR-074: Package install history pattern requires further rules
status: experimental | level: low | category: incident | service: package_install_history | **disabled (placeholder)** | remote list

Placeholder: PackageInstallHistoryEntry telemetry reaches the rule engine via evaluatePackageInstallHistory(). Detection logic TBD by #87 follow-ups.

```yaml
detection:
  selection: {source|contains: BUGREPORT}
  condition: selection
```

### ANDRODR-075: Platform compat override pattern requires further rules
status: experimental | level: low | category: incident | service: platform_compat | **disabled (placeholder)** | remote list

Placeholder: PlatformCompatChange telemetry reaches the rule engine via evaluatePlatformCompat(). Detection logic TBD by #87 follow-ups.

```yaml
detection:
  selection: {source|contains: BUGREPORT}
  condition: selection
```

### ANDRODR-076: Database path access pattern requires further rules
status: experimental | level: low | category: incident | service: db_info | **disabled (placeholder)** | remote list

Placeholder: DatabasePathObservation telemetry reaches the rule engine via evaluateDatabasePathObservations(). Detection logic TBD by #87 follow-ups.

```yaml
detection:
  selection: {source|contains: BUGREPORT}
  condition: selection
```

### ANDRODR-077: Sideloaded app impersonating popular application
status: experimental | level: high | category: incident | service: app_scanner | remote list

A sideloaded app uses a package name prefix belonging to a well-known application (WhatsApp, Snapchat, Instagram, etc.) but was not installed from a trusted app store. Stalkerware and trojans commonly disguise themselves using package names similar to popular apps to avoid suspicion.

```yaml
detection:
  selection:
    is_sideloaded: true
    package_name|startswith: [com.whatsapp., com.snapchat., com.instagram., com.facebook., org.telegram.,
      com.tiktok., com.twitter., com.spotify., com.netflix., com.amazon., com.paypal., com.ebay., com.uber.]
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not filter_known_good
```

### ANDRODR-078: Massistant Chinese mobile forensic tool installed
status: production | level: critical | category: incident | service: app_scanner | remote list

Detects the Massistant Android mobile forensic client installed on this device. Massistant is developed by Xiamen Meiya Pico Information Co., Ltd. (rebranded SDIC Intelligence) and used by Chinese mainland Public Security Bureaus to extract SMS, contacts, GPS, photos, audio and messaging-app data from physically seized devices. The successor to MFSocket (2019). Documented by Lookout in July 2025.

```yaml
detection:
  selection:
    package_name: [com.meyapico.massistant]
  filter_system_app: {is_system_app: true}
  condition: selection and not filter_system_app
```

### ANDRODR-079: Embedded data-broker SDK — Outlogic (X-Mode Social)
status: production | level: medium | category: incident | service: app_scanner | remote list

This app contains the Outlogic (formerly X-Mode) data-broker SDK. X-Mode was banned from the Play Store in December 2020 after reporting tied its location feed to US military and federal law-enforcement buyers; the FTC settled with successor Outlogic in April 2024 over the sale of sensitive location data.

```yaml
detection:
  selection:
    embedded_component_class|contains: [io.xmode.BcnConfig, io.xmode.locationsdk]
  filter_system_app: {is_system_app: true}
  condition: selection and not filter_system_app
```

### ANDRODR-080: Embedded data-broker SDK — Venntel (Gravy GOLD legacy)
status: production | level: medium | category: incident | service: app_scanner | remote list

This app contains the legacy Gravy GOLD / Venntel data-broker SDK. Venntel resold the location feed to ICE, CBP, DEA, and US military customers per Senator Wyden's investigations and the December 2024 FTC complaint.

```yaml
detection:
  selection:
    embedded_component_class|contains: [com.timerazor.gravysdk, com.gravy.gravysdk]
  filter_system_app: {is_system_app: true}
  condition: selection and not filter_system_app
```

### ANDRODR-081: Embedded data-broker SDK — Predicio (Telescope)
status: production | level: medium | category: incident | service: app_scanner | remote list

This app contains the Predicio 'Telescope' data-broker SDK. Predicio was removed from Google Play and the App Store in February 2021 after reporting exposed that the Salaat First Muslim prayer app exfiltrated user location to broker servers. The SDK is defunct, but historical versions persist in apps that have not been re-published.

```yaml
detection:
  selection:
    embedded_component_class|contains: [com.telescope.android, io.predic.tracker]
  filter_system_app: {is_system_app: true}
  condition: selection and not filter_system_app
```

### ANDRODR-082: Embedded data-broker SDK — Cuebiq
status: production | level: medium | category: incident | service: app_scanner | remote list

This app contains the Cuebiq location-data broker SDK. Cuebiq-sourced data was used by the December 2019 New York Times 'Privacy Project' to re-identify named individuals from supposedly-anonymous datasets, including a US Secret Service agent traveling with the President. Cuebiq announced an SDK sunset in 2021, but historical versions persist in apps that have not been re-published.

```yaml
detection:
  selection:
    embedded_component_class|contains: [com.cuebiq.cuebiqsdk.model.Collector, com.cuebiq.cuebiqsdk.receiver.CoverageReceiver]
  filter_system_app: {is_system_app: true}
  condition: selection and not filter_system_app
```

### ANDRODR-083: App embeds broker SDK and holds sensitive location permission
status: experimental | level: high | category: incident | service: app_scanner | remote list

This app combines a documented data-broker SDK (Outlogic, Venntel, Predicio, or Cuebiq) with permission to access your precise location. The two signals together indicate an active broker pipeline — ordinary-looking apps (weather, classifieds, dating, games) embed these SDKs to monetize precise-movement data, which has historically been sold to law-enforcement and military buyers.

```yaml
detection:
  broker_sdk:
    embedded_component_class|contains: [io.xmode.BcnConfig, io.xmode.locationsdk, com.timerazor.gravysdk,
      com.gravy.gravysdk, com.telescope.android, io.predic.tracker, com.cuebiq.cuebiqsdk.model.Collector,
      com.cuebiq.cuebiqsdk.receiver.CoverageReceiver]
  sensitive_location: {permissions|contains: ACCESS_FINE_LOCATION}
  filter_system_app: {is_system_app: true}
  condition: broker_sdk and sensitive_location and not filter_system_app
```

### ANDRODR-087: Sideloaded app emulating a contactless payment card (NFC relay)
status: experimental | level: high | category: incident | service: app_scanner | remote list

A sideloaded app registers an NFC card-emulation service (BIND_NFC_SERVICE — HostApduService or OffHostApduService) and holds the NFC permission. NFC-relay malware such as SuperCard X and the "Ghost Tapped" cluster uses a card-emulation service to relay a victim's contactless payment card to a criminal's POS or ATM terminal in real time. Legitimate apps with this capability are almost always installed from an app store or are known-good.

```yaml
detection:
  selection: {is_sideloaded: true, service_permissions|contains: BIND_NFC_SERVICE, permissions|contains: NFC}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not filter_known_good
```

### ANDRODR-088: Sideloaded app with screen-overlay and accessibility access (banking-trojan takeover)
status: experimental | level: high | category: incident | service: app_scanner | remote list

A sideloaded app combines the screen-overlay permission (SYSTEM_ALERT_WINDOW) with an accessibility service. This is the core Android banking-trojan device-takeover pattern: the overlay draws a fake credential screen over a real banking app while the accessibility service auto-grants permissions, auto-clicks, and harvests typed input and on-screen content (Crocodilus, PixRevolution, AntiDot).

```yaml
detection:
  selection: {is_sideloaded: true, permissions|contains: SYSTEM_ALERT_WINDOW, has_accessibility_service: true}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db}
  condition: selection and not filter_known_good
```

### ANDRODR-089: Sideloaded app with SMS interception and notification access (OTP-theft banker)
status: experimental | level: high | category: incident | service: app_scanner | remote list

A sideloaded app combines the RECEIVE_SMS permission (real-time interception of incoming texts) with a NotificationListenerService binding (reading every notification). Together on an unvetted, sideloaded app this is the OTP-theft signature of SMS-stealing banking trojans: the app siphons one-time passcodes and 2FA codes both as they arrive by SMS and as they surface in notification shades, defeating SMS- and push-based two-factor authentication.

```yaml
detection:
  selection: {is_sideloaded: true, permissions|contains: RECEIVE_SMS, service_permissions|contains: BIND_NOTIFICATION_LISTENER_SERVICE}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db, installer|ioc_lookup: trusted_installer_db}
  condition: selection and not filter_known_good
```

### ANDRODR-092: WebAPK impersonating a protected brand
status: experimental | level: high | category: incident | service: app_scanner | remote list

A Chrome-minted web app (WebAPK) uses a protected brand's display name, but its web scope does not belong to that brand's official domains. Google's WebAPK minting service is unauthenticated: any website can be minted into a Google-signed WebAPK, and credential-phishing sites impersonating banks have shipped this way (documented PKO Bank Polski case).

```yaml
detection:
  selection: {package_name|startswith: org.chromium.webapk., app_name|ioc_lookup: brand_name_db}
  scope_legit: {webapk_scope|ioc_lookup: brand_domain_db}
  condition: selection and not scope_legit
```

### ANDRODR-093: Sideloaded app impersonating a protected brand
status: experimental | level: high | category: incident | service: app_scanner | remote list

A native app uses a protected brand's display name (a bank or payment provider) but was not installed from a trusted app store. Banking trojans and phishing droppers routinely name themselves after the institution they target. Chrome-minted WebAPKs (org.chromium.webapk.*) are excluded here and judged by the sharper scope-anchored androdr-092 instead.

```yaml
detection:
  selection: {is_system_app: false, app_name|ioc_lookup: brand_name_db}
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  filter_known_good: {package_name|ioc_lookup: known_good_app_db, installer|ioc_lookup: trusted_installer_db}
  filter_webapk: {package_name|startswith: org.chromium.webapk.}
  condition: selection and not store_installed and not filter_known_good and not filter_webapk
```

### ANDRODR-094: App embedding MoYu Group AdmoyuService component (BADBOX)
status: experimental | level: critical | category: incident | service: app_scanner | remote list

Detects an installed app whose manifest declares a component class containing 'AdmoyuService' — the service name observed by Kaspersky in com.abc.nexus, the TV set-top variant of the MoYu Group (BADBOX platform) zhima residential-proxy and ad-fraud chain. The name derives from MoYu's admoyu.com ad-fraud infrastructure. Component-class fingerprinting extends detection to repackaged or renamed variants that keep internal component names, coverage the package-name IOC database cannot provide (cf.

```yaml
detection:
  selection:
    embedded_component_class|contains: [AdmoyuService]
  condition: selection
```

### ANDRODR-095: Sideloaded app with accessibility service and nearby-device relay permissions (mesh exfiltration)
status: experimental | level: high | category: incident | service: app_scanner | remote list

An app installed outside the device's trusted stores declares an accessibility service and simultaneously requests the Wi-Fi Direct discovery permission (NEARBY_WIFI_DEVICES) plus Bluetooth proximity permissions (BLUETOOTH_CONNECT / BLUETOOTH_ADVERTISE).

```yaml
detection:
  selection: {is_system_app: false, has_accessibility_service: true, requested_permissions: android.permission.NEARBY_WIFI_DEVICES}
  selection_bluetooth:
    requested_permissions: [android.permission.BLUETOOTH_CONNECT, android.permission.BLUETOOTH_ADVERTISE]
  store_installed: {installer|ioc_lookup: trusted_installer_db}
  condition: selection and selection_bluetooth and not store_installed
```

### ANDRODR-109: Midnight Mimosa preinstalled enabler (fake system app on firmware)
status: experimental | level: critical | category: incident | service: app_scanner | remote list

A system app installed from device firmware matches one of four package names Bitdefender Labs documented (2026-10-08) as Midnight Mimosa enabler builds (the four annotated ones; four unannotated family members are held back pending a second source): platform-signed fake 'System' apps preinstalled on low-cost MediaTek Android devices (genuine budget models such as Doogee S200 X and Cubot KINGKONG X, plus counterfeits) across 150+ countries.

```yaml
detection:
  selection:
    is_system_app: true
    package_name: [com.android.system.lite, com.android.sys.prot, com.android.sys.gmsprot, com.android.sys.dts]
  condition: selection
```

### ANDRODR-110: Known-bad package was uninstalled (possible anti-forensics)
status: experimental | level: high | category: incident | service: battery_daily | remote list

The battery-stats daily history of an imported bug report records the uninstall of a package listed in the known-bad package IOC database. Removing an implant before an examination is a common anti-forensics step; the app is gone, so this is historical evidence that a listed threat was on the device.

```yaml
detection:
  selection: {event_type: package_uninstall, package_name|ioc_lookup: package_ioc_db}
  condition: selection
```

### ANDRODR-113: Embedded residential-proxy SDK — Bright SDK (Bright Data, formerly Luminati)
status: experimental | level: high | category: incident | service: app_scanner | remote list

This app contains Bright SDK, the residential-proxy SDK of Bright Data (formerly Luminati). An app that embeds it can use this device's internet connection to carry other people's traffic, so that traffic appears to come from this device's address. The app's publisher is paid for this. The SDK asks for consent in wording the publisher chooses, and AndroDR cannot see whether consent was given.

```yaml
detection:
  bright_sdk_component:
    embedded_component_class|startswith: [io.lum.sdk., io.topvpn.vpn_api., org.hola.peer., brdat.sdk., com.android.eapx.]
  bright_sdk_native_lib:
    embedded_native_lib|startswith: [libtopvpn_, libhola_svc]
  condition: bright_sdk_component or bright_sdk_native_lib
```


## Category: Timeline atoms

### ANDRODR-ATOM-APP-LAUNCH: Atom — app launch event
status: production | level: informational | category: incident | service: timeline | remote list

Internal atom rule. Matches app_foreground timeline events (from UsageStatsScanner) for use by correlation rules. Not rendered as a standalone finding.

```yaml
detection:
  selection: {category: app_foreground}
  condition: selection
```

### ANDRODR-ATOM-DEVICE-ADMIN-GRANT: Atom — device admin granted
status: production | level: informational | category: incident | service: timeline | remote list

Internal atom rule. Matches raw device admin grant events for use by correlation rules.

```yaml
detection:
  selection: {category: device_admin_grant}
  condition: selection
```

### ANDRODR-ATOM-DNS-LOOKUP: Atom — DNS IOC match
status: production | level: informational | category: incident | service: timeline | remote list

Internal atom rule. Matches DNS lookups whose domain matched an IOC indicator (recorded in forensic_timeline with category=ioc_match).

```yaml
detection:
  selection: {category: ioc_match}
  condition: selection
```

### ANDRODR-ATOM-PACKAGE-INSTALL: Atom — package install event
status: production | level: informational | category: incident | service: timeline | remote list

Internal atom rule. Matches raw package install events for use by correlation rules. Not rendered as a standalone finding.

```yaml
detection:
  selection: {category: package_install}
  condition: selection
```

### ANDRODR-ATOM-PERMISSION-USE: Atom — permission used (AppOps)
status: production | level: informational | category: incident | service: timeline | remote list

Internal atom rule. Matches permission usage events recorded by AppOpsModule (forensic_timeline category=permission_use).

```yaml
detection:
  selection: {category: permission_use}
  condition: selection
```


## Category: Correlation rules

### ANDRODR-CORR-001: Sideloaded install followed by device admin grant
status: experimental | severity: high | type: temporal_ordered | bundled only

Detects an install event followed by a device admin grant on the same package within one hour. Strong indicator of a sideloaded surveillance app gaining persistence. NOTE: requires a device_admin_grant emitter to be added; until then this rule will load and parse but not fire on real events. See issue #79.

```yaml
correlation:
  type: temporal_ordered
  rules: [androdr-atom-package-install, androdr-atom-device-admin-grant]
  timespan: 1h
  group-by: [package_name]
```

### ANDRODR-CORR-002: Sideloaded install followed by permission use
status: production | severity: high | type: temporal_ordered | bundled only

Detects an install event followed by an AppOps permission use on the same package within one hour. Captures sideloaded surveillanceware that immediately exercises sensitive permissions after install.

```yaml
correlation:
  type: temporal_ordered
  rules: [androdr-atom-package-install, androdr-atom-permission-use]
  timespan: 1h
  group-by: [package_name]
```

### ANDRODR-CORR-003: Permission use followed by suspicious DNS lookup
status: production | severity: high | type: temporal_ordered | bundled only

Detects an AppOps permission use followed within 30 minutes by a DNS lookup that matched an IOC indicator. Possible C2 activation right after data access.

```yaml
correlation:
  type: temporal_ordered
  rules: [androdr-atom-permission-use, androdr-atom-dns-lookup]
  timespan: 30m
  group-by: [package_name]
```

### ANDRODR-CORR-004: Surveillance permission burst
status: production | severity: high | type: event_count | bundled only

Three or more AppOps permission use events within five minutes on the same package. Indicates a permission accept/use burst common to surveillanceware first-run flows.

```yaml
correlation:
  type: event_count
  rules: [androdr-atom-permission-use]
  timespan: 5m
  group-by: [package_name]
```

---

## Retired and withdrawn rules

- **ANDRODR-005** (Graphite/Paragon domain IOC match) was retired 2026-10-15.
  It only re-labelled androdr-003 hits and its two domains were invented
  placeholders. Paragon Graphite domains now live in `ioc-data/c2-domains.yml`
  and androdr-003 detects them.
- **ANDRODR-004** is now the APK file-hash IOC rule. The earlier IP-address IOC
  proposal under this ID was never built (IP filtering is out of scope; DNS only).
- **ANDRODR-018** (packer/obfuscator detection) and **ANDRODR-030** (known
  spyware process name) appeared in earlier drafts of this catalog but have no
  shipped rule.

---

## Summary

| Group | Rules |
|-------|-------|
| IOC matching (001-004) | 4 |
| App behavioral heuristics (010-017) | 8 |
| File and artifact detection (020, 108) | 2 |
| Device posture (040-052, 114) | 14 |
| Other telemetry and campaign rules (060-095, 109, 110, 113) | 34 |
| Timeline atoms (androdr-atom-*) | 5 |
| Correlation rules (androdr-corr-*) | 4 |

**Total: 71 bundled rule files.** 62 are detection rules (14 `device_posture`,
48 `incident`), of which 5 (072-076) are disabled placeholders. 5 are timeline
atoms and 4 are correlation rules. The remote rule list (`rules.txt` and the
signed `rules.sha256`) carries 67 of these; the 4 correlation rules are bundled
only.
