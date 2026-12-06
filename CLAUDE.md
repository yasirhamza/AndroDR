# AndroDR — Claude Code Guide

## What this project is
AndroDR is an Android security / EDR (Endpoint Detection & Response) app built
with Kotlin, Jetpack Compose, Hilt, Room, and WorkManager.  It scans installed
apps for risk signals, audits device security flags, monitors DNS traffic via a
local VPN service, and generates structured security reports.

## Build requirements
- **JDK 21** (`java -version` must report 21.x)
- **Android SDK** with compile SDK 36 and build-tools (set `ANDROID_HOME` or
  let `local.properties` point to your SDK)
- **No API keys or secrets** required; the project compiles and runs fully
  offline

## Common commands

```bash
# Assemble a debug APK
./gradlew assembleDebug

# Run unit tests
./gradlew testDebugUnitTest

# Run lint
./gradlew lintDebug

# Install on a connected device / emulator
./gradlew installDebug

# Build a release APK (minified + shrunk)
./gradlew assembleRelease

# Refresh bundled known-good apps snapshot (requires network)
python3 scripts/generate_known_good_apps.py
```

## Architecture reference

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the architecture, module map, and design principles. Keep that document as the single source of truth — do not duplicate its content here.

## AI pipeline & review conventions

See [`docs/AI-PIPELINE-CONVENTIONS.md`](docs/AI-PIPELINE-CONVENTIONS.md) for the review/approval workflow (two-reviewer cycle, HitL gate before commits, no speculative edits), architectural decisions that constrain future detection work (rule-driven YAML, rule-repo mirroring, IP filtering parked), and roadmap/contact pointers. Anything AI-assisted touching this codebase should follow it.

## Development workflow
All pull requests target **`main`**. Feature work lives on topic branches
(e.g. `feat/<issue-number>-<short-name>`, `fix/<topic>`, `docs/<topic>`)
branched from `main`, then merged back via PR.

## Lint / code style
The project uses the default Android Lint configuration.  Run
`./gradlew lintDebug` before submitting changes; treat warnings as errors
in release builds.

## Regression policy

**Every mistake fixed becomes a durable deterministic test.** When a bug or
review finding is fixed, the fix lands *with* a check that deterministically
fails on the original mistake — a unit test, cross-check test, or an enabled
detekt/lint rule — wired into both the local gates (`./gradlew
testDebugUnitTest`, `./gradlew detekt`, `./gradlew lintDebug`) and GitHub CI.
A fix without a regression gate is not done. Non-behavioral mistakes map to
the nearest enforceable gate (e.g. activating the detekt rule that would have
caught them) rather than being skipped.

## Running on a physical device
1. Enable **Developer Options** and **USB Debugging** on the device.
2. `adb devices` — confirm the device is listed.
3. `./gradlew installDebug` — builds and installs.
4. The VPN feature requires the user to accept the VPN permission prompt on
   first launch; it cannot be pre-granted.

## Local development

### Android SDK
Set `ANDROID_HOME` before running any ADB or emulator commands:

    export ANDROID_HOME=~/Android/Sdk
    export PATH=$PATH:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator

Add the above to `~/.bashrc` / `~/.zshrc` to persist across sessions.

### Smoke test (local emulator)
Runs a headless AVD, installs the debug APK, launches the app, and checks logcat
for crashes:

    ./scripts/smoke-test.sh

AVD: `Medium_Phone_API_36.1` (API 36). Requires `ANDROID_HOME` set.
Debug package ID: `com.androdr.debug` (applicationIdSuffix = ".debug").

### Submodule: android-sigma-rules

The sigma-rules repo is the authoritative source for the rule schema
(`rule-schema.json`). It lives at `third-party/android-sigma-rules/` as a
git submodule.

    # After cloning AndroDR (one-time setup):
    git submodule update --init

    # When you need to update the submodule to pick up upstream changes:
    cd third-party/android-sigma-rules && git pull origin main && cd ../..
    git add third-party/android-sigma-rules
    git commit -m "build: bump android-sigma-rules submodule"

**Adding a new field or logsource service to `SigmaRuleParser.kt`:**

1. Open a PR in `android-sigma-rules` updating `validation/rule-schema.json`
2. Merge that PR
3. In your AndroDR PR: bump the submodule pointer AND make the Kotlin change
4. `BundledRulesSchemaCrossCheckTest` will fail if the schema and parser disagree

**Submodule update direction (AI pipeline → AndroDR):** The submodule
pointer stays pinned until explicitly bumped. New rules added upstream by
`/update-rules` don't affect the build until they're bundled into
`app/src/main/res/raw/`. Bump the submodule when you need upstream schema
changes (e.g., after the AI pipeline reveals a schema gap).

**Signed release index (`release.json`) — the trust root since #238:** the app
trusts default-repo content only through `release.json` + `release.json.sig`,
signed by the owner's hardware key, with a rollback floor. The two manifests below
are used only when their SHA-256 equals the signed entry, and for the default repo
the rule file list is the signed `rules.sha256` (not `rules.txt`). Every failure
fails closed and is recorded as a feed_health reason; how the reasons, the failure
facts and androdr-114's thresholds fit together is in `docs/ARCHITECTURE.md` §4.3
(single source). Operational rules:
- **Every change to delivered content (a rule listed in `rules.txt`, an
  `ioc-data/*.yml` file, either manifest) ends with the owner running the trusted
  `sign-release.py` on the rules branch** (rules README, "Publishing"); an unsigned
  or stale-signed change is refused on-device. **Agents never sign.**
- The intel feeds' alarm policy (1 h integrity failure, 36 h any failure) lives in
  androdr-114, not in Kotlin: the app only emits `intel_integrity_failure_ms` and
  `intel_critical_failure_ms`.

**Rule manifest integrity (`rules.sha256`) — keep it in sync:** The app fetches
`rules.txt` + `rules.sha256` from `android-sigma-rules` main and, for the default
repo, **fails closed**. A rule whose content hash doesn't match the manifest is
dropped; a rule listed in `rules.txt` but absent from the manifest is dropped; and
a `rules.sha256` that is missing, unfetchable, empty/corrupt, or not the one the
signed `release.json` names causes **all** remote rules to be dropped rather than
loaded unverified. (Custom rule URLs configured in settings
stay lenient: they may ship no manifest and no signature.) A rule edited without
regenerating `rules.sha256` and re-signing is therefore *silently dropped
on-device*. Whenever you change a rule listed in `rules.txt`, regenerate the
manifest, then the owner signs:

```bash
cd third-party/android-sigma-rules
while read -r f; do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done < rules.txt > rules.sha256
```

`RuleManifestIntegrityTest` (AndroDR unit tests) fails the build if the pinned
submodule's manifest has drifted, and `android-sigma-rules`'s `validate.yml`
gates that repo directly. **The rules-repo gate is live as of 2026-07-03**
(verified green on all three trigger paths: `pull_request`, `push` to main,
and manual `workflow_dispatch` — the last added via rules PR #41 as a standing
re-validation lever). Rules-repo PRs must have a green `validate` check before
merge; AndroDR's CI remains the second, independent guard via the pinned
submodule.

**IOC data manifest (`ioc-data.sha256`):** any edit to an `ioc-data/*.yml` file in
the rules repo must regenerate `ioc-data.sha256`, then the owner signs:

```bash
cd third-party/android-sigma-rules
for f in $(ls ioc-data/*.yml | sort); do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done > ioc-data.sha256
```

Rules CI fails on a stale manifest. The app verifies it, fail-closed:
`IocDataManifest` fetches `ioc-data.sha256` and uses a remote `ioc-data` file
(`PublicRepoIocFeed`, `BrandImpersonationResolver`, `OemPrefixResolver`) only when
its SHA-256 matches. A mismatched file, a file missing from the manifest, or a
manifest that is missing, unfetchable, empty/corrupt or not the one the signed
`release.json` names means no remote `ioc-data` is used (bundled lists and mirror
feeds still work), so an `ioc-data` edit without a regenerated manifest and a fresh
signature is silently dropped on-device. `IocDataManifestIntegrityTest`
(AndroDR unit tests), the sibling of `RuleManifestIntegrityTest`, fails the build if
the pinned submodule's `ioc-data.sha256` has drifted, hashing each file the way the
device does (`ManifestVerifier.sha256` over UTF-8 text).

**Safe ordering for any rule or `logsource-taxonomy.yml` change** (so AndroDR CI
gates *before* the change reaches production — the app pulls rules from
`android-sigma-rules` main on a 12h cycle, not from the submodule, so a broken
manifest on main is live for up to 12h regardless of the submodule. Since #268
the taxonomy is the trust root of `validate-rule.py`'s field lint, so taxonomy
edits — including status flips like `unwired` → `active` — follow this same
ordering; the AndroDR-side gates are `LogsourceTaxonomyCrossCheckTest` +
`DetectionFieldCrossCheckTest`):

1. Edit the rule YAML on an `android-sigma-rules` branch + regenerate `rules.sha256`
   (the manifest regen applies only when `rules.txt`-listed files change —
   taxonomy-only edits skip it).
2. Owner signs on the branch, before bumping the submodule: `sign-release.py`
   after reviews pass, rebased on main (re-sign after any rebase). Skipped only
   when no delivered content changed (e.g. taxonomy-only).
3. Bump the AndroDR submodule pointer to that branch commit in an AndroDR PR.
4. Confirm `RuleManifestIntegrityTest` and `ReleaseSignatureIntegrityTest` are
   green in AndroDR CI.
5. Only then merge the `android-sigma-rules` branch to main.
6. Re-point the submodule at the resulting main commit. Release APKs bake the
   rollback floor from the pin, so release builds refuse to run unless the pin
   is on rules main: `release.yml` in CI, and locally the Gradle task
   `verifyRulesPinOnMain`, which `assembleRelease` and `bundleRelease` depend on
   (it fetches rules main, so a release build needs the network; there is no
   bypass; debug builds are not gated).

**Signed-release gates (#238):** run `./gradlew test detekt lintDebug` — `test`,
not only `testDebugUnitTest`, because `RulesRepoEndpointReleaseTest` runs in the
release unit tests. `ReleaseSignatureIntegrityTest` stays red after any rule or
`ioc-data` change until the owner re-signs the rules branch; that is expected.

**Debug builds and the battery:** a debug build whose submodule pin is on an
unmerged, signed rules branch bakes a rollback floor newer than rules main, so
against production it refuses main's release as `rollback_refused` (and raises
androdr-114 after an hour). For the v1.0 battery, serve the pinned tree to the
debug build through the debug-only loopback override instead (test-adversary
README, "Signed intel releases"), and run the `intel_integrity` regression
profile as part of the battery. A custom rule URL can no longer replace an
existing rule id (it may only add new ones), so pointing Custom Rule URLs at a
rules branch no longer tests edits to existing rules.
