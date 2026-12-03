# Signed intel releases (v1.0 headline feature) — design

Issue: #238 part 2 (milestone **v1.0**). Status: approved by the owner 2026-12-02; implemented
(AndroDR branch `feat/238-signed-releases`, rules branch `feat/signed-releases`).

## 1. Intent

AndroDR pulls rules and IOC data from `android-sigma-rules` `main` every 12 h
(`IntelRefresher`, via `IocUpdateWorker`) and from the manual refresh paths.
Merging to rules `main` ships content to every install without an app release.
Today the only integrity control is the pair of hash manifests (`rules.sha256`,
`ioc-data.sha256`), which are fetched over the **same channel** as the files
they describe. They detect transport desync and per-file CDN tampering, not a
compromise of the repo, the GitHub org, or the owner's GitHub account. Such a
compromise would let an attacker blind detection fleet-wide, or push weaponised
false positives (flag a bank / 2FA app as malware) within one refresh cycle.

After this feature, the app accepts default-repo rule and IOC content **only
if the owner approved it**, proven by a signature made on a hardware key that
never leaves the owner's possession. This is the gate for going from beta to
production (v1.0).

## 2. Goals, non-goals, anti-goals

Goals
- G1. Remote rules and remote `ioc-data` are used only when covered by a valid
  owner signature.
- G2. Rollback protection: a validly signed but *older* release is refused.
- G3. Rules and IOC data always come from the same signed release (no mixing
  a new rule set with an old IOC set).
- G4. Losing or breaking one signing key does not require an emergency app
  release.
- G5. Owner workload: one signing action (fingerprint) per publish, only when
  content changes.
- G6. A verification failure is visible on the device (feed health + the
  stale-intel finding), distinguishable from a plain network outage.

Non-goals
- Custom rule URLs from settings (user-chosen, stay lenient, unsigned).
- Third-party mirror feeds (MVT, HaGeZi, ThreatFox, Zimperium, OSV, CISA KEV,
  etc.) — not ours to sign. Their existing controls are unchanged.
- The bundled cold-start copies in `app/src/main/res/raw/` — they ship inside
  the signed APK already.
- Signature expiry / freshness (owner decision 2026-12-02: **no expiry**).

Anti-goals (would make this a failure even if it "works")
- The private key, or anything that can sign without the owner's finger,
  being reachable by GitHub, CI, the `/update-rules` pipeline, or any agent
  running as the owner's user.
- Any fallback that loads unsigned default-repo content (fail-open).
- A merge that is unsigned reaching `main` in normal operation and silently
  dropping remote content on every phone.
- Hand-rolled Ed25519 arithmetic.

## 3. Constraints and facts found

- Owner's signing hardware: **YubiKey C Bio – FIDO Edition**, firmware 5.7.2,
  FIDO-only (no OpenPGP / PIV / CCID), PIN set, fingerprints enrolled,
  "always require user verification" on. → Signing must use FIDO2 via
  OpenSSH security keys: key type `ed25519-sk`, `ssh-keygen -Y sign`.
  The owner has a second YubiKey (model to confirm; any FIDO2 key with Ed25519
  works as backup).
- App `minSdk = 26`: no platform Ed25519. BouncyCastle `bcprov-jdk18on` 1.85
  is already in the version catalog (test scope only).
- Rules repo `main` is branch-protected with `enforce_admins`; required check
  `validate`. All changes land by PR (~10 merges/month recently). No workflow
  commits to `main` automatically (`ioc-drift.yml` only reports).
- Default-repo fetch paths today:
  - `SigmaRuleFeed.fetchFromRepo` — `rules.txt`, `rules.sha256`, then each rule
    file; fail-closed for the default repo (`requireManifest = true`).
    It uses its own blocking `HttpURLConnection` fetch (500 KB cap), not
    `SafeHttpFetch`. Callers: `IntelRefresher.refreshSigmaRules` (records
    feed health) and the cold-start bootstrap in `ScanOrchestrator` (the one
    sanctioned unrecorded call).
  - `IocDataManifest` — `ioc-data.sha256` (10 min cache), then per-file
    `verified(path)` via `SafeHttpFetch`. Consumers: `PublicRepoIocFeed`
    (which also verifies `campaigns.yml` and hands it to `CampaignRegistry`),
    `OemPrefixResolver`, `BrandImpersonationResolver`, `TrackerRegistry`.
  - All hashing goes through `ManifestVerifier`.
- Remote rules live in memory (`SigmaRuleEngine.setRemoteRules`); an empty or
  failed fetch keeps the previous in-memory set. Remote IOC rows persist in
  Room. So "keep last good content" holds within a process; after a restart a
  failed verification means bundled-only rules until the next good fetch.
- `feed_health` + `FeedHealthRecorder` exist; `CRITICAL_FEEDS = {sigma_rules,
  public_repo_ioc}`, critical stale threshold 36 h. #245 (stale-intel finding)
  is designed but not built; it notes the need to tell a security failure from
  an outage.
- Safe-ordering protocol for rules changes (CLAUDE.md) and the
  `RuleManifestIntegrityTest` / `IocDataManifestIntegrityTest` gates against
  the pinned submodule.
- Old app binaries must keep working unchanged after the rules repo starts
  publishing signed releases (they ignore unknown files).

## 4. Approaches considered

- **A. One signature per manifest** (`rules.sha256.sig`, `ioc-data.sha256.sig`,
  two counters). Smallest app change. Rejected: two fingerprints when a merge
  touches both, and an attacker controlling the channel can pair independently
  signed halves from different times (violates G3).
- **B. One signed release index per publish — CHOSEN by owner 2026-12-02.**
  A small `release.json` names a monotonic version and the SHA-256 of both
  manifests; one `release.json.sig`. One fingerprint, one counter, rules and
  IOC data bound together. The existing manifests and per-file checks stay
  exactly as they are underneath.
- **C. Sign every file.** Rejected: dozens of fingerprints per publish, no
  security gain over B.

Key custody options considered: (1) hardware key with owner touch — **chosen**;
(2) key in a GitHub Actions secret — rejected, a GitHub compromise yields the
key, which is the threat; (3) file key on an offline machine — same strength
as (1), more friction.

Verification library: BouncyCastle lightweight `Ed25519Signer` (pinned to the
catalog version) — owner did not object. Rejected: hand-rolled Ed25519
(anti-goal), Tink (much larger, more surface than needed), platform API
(absent below API 33).

## 5. Design

### 5.1 Release index (rules repo root)

`release.json` (UTF-8, LF, canonical form produced only by the signing tool):

```json
{
  "format": 1,
  "version": 42,
  "manifests": {
    "rules.sha256": "<lowercase hex sha256 of the file's bytes>",
    "ioc-data.sha256": "<lowercase hex sha256>"
  }
}
```

- `version` is the signing time in UTC Unix seconds, and strictly greater than
  the version on `main` (tool uses `max(now, main.version + 1)`). Time-based
  versions make every signature unique and ordered: any release signed later
  — including a fresh re-sign after an abandoned PR — supersedes everything
  signed before it (see 5.7).
- Hashes are over the exact UTF-8 text the app fetches, computed with
  `ManifestVerifier.sha256` semantics (same as today's per-file checks).
- `format` lets a later binary recognise a future layout; this binary rejects
  any `format` other than `1` (fail closed).

`release.json.sig`: an OpenSSH `SSHSIG` armored signature over the exact bytes
of `release.json`, namespace **`androdr-intel-release`**, hash `sha512`, made
by an `ed25519-sk` key.

### 5.2 Signing tool (rules repo, `scripts/sign-release.sh` or `.py`)

Run by the owner on their machine, on the PR branch, as the last step before
merge:

1. Refuse unless the working tree is clean and the branch is up to date with
   `origin/main`.
2. Regenerate `rules.sha256` and `ioc-data.sha256` with the documented
   commands (so the owner can't sign a stale manifest).
3. Read `version` from `origin/main:release.json`; write `release.json` with
   `max(now_utc_seconds, main_version + 1)` and the two manifest hashes.
   Sign only after the PR's reviews have passed — signing is the last act
   before merge, and anything signed is shippable (5.7).
4. **Show what is being signed** before asking for the fingerprint: version,
   the list of changed rule / ioc-data files vs `origin/main` (names + line
   counts), and the two manifest hashes. Ask for explicit `y`.
5. `ssh-keygen -Y sign -f <sk key handle> -n androdr-intel-release
   release.json` → owner touches the key and scans a fingerprint.
6. Verify locally with `ssh-keygen -Y verify` against `allowed_signers`, then
   commit `release.json` + `release.json.sig` (+ regenerated manifests).

The key handle file (`id_ed25519_sk_androdr_release`) contains no secret; it is
useless without the physical key and the owner's fingerprint. Owner habit:
only scan a fingerprint for a signing run they started themselves.

Concurrent PRs: two branches both signing `N+1` conflict on `release.json`;
the second must rebase and re-sign. Accepted.

### 5.3 Rules-repo CI (`validate.yml`, a step in the existing required job)

A step inside the existing required job "Validate rules.sha256 manifest" (a new
job would change the required status checks), run by `validation/check-release.py`.
It catches mistakes; it is not a security boundary, since a PR controls its own
workflow. Checks:

- `release.json` parses, `format == 1`, hashes match the committed manifests.
- `ssh-keygen -Y verify -f validation/allowed_signers -I androdr-release
  -n androdr-intel-release -s release.json.sig < release.json` passes.
- On PRs: `version` is strictly greater than the base branch's `version`
  whenever any file covered by the manifests, either manifest, or
  `release.json` changed. A PR that touches no delivered content may leave
  `release.json` alone.
- `validation/allowed_signers` holds the same two public keys baked into the
  app (`namespaces="androdr-intel-release"`). OpenSSH's allowed-signers
  format has **no** `verify-required` option (found 2026-12-02 on first
  real signing), so `ssh-keygen -Y verify` alone accepts touch-only
  signatures. CI therefore also parses the signature and requires type
  `sk-ssh-ed25519@openssh.com` with flags UP|UV (`0x05`), the same check
  the app makes. A cross-check test in AndroDR (below) keeps the keys in
  sync.

Effect: in normal operation an unsigned or stale-signed merge cannot reach
`main`, so phones never see a "merged but unsigned" state. If branch
protection itself is bypassed (the attack case), phones refuse the content —
which is the point.

### 5.4 App: `SignedReleaseVerifier` (new, `com.androdr.integrity`)

Single entry point used by both fetch paths:

```
interface ReleaseGate {
    suspend fun current(): ReleaseOutcome   // Verified(ReleaseIndex) or Refused(IntegrityReason)
    fun checkManifest(index: ReleaseIndex, name: String, manifestBody: String): IntegrityReason?
}
data class ReleaseIndex(val version: Long, val manifestHashes: Map<String, String>)
```
`SignedReleaseVerifier` implements it; `commit(index)` raises the floor.

Steps:
1. Fetch `release.json` and `release.json.sig` from `RULES_REPO_BASE_URL`
   via `SafeHttpFetch` (`CappedRemoteText`, size cap 4 KB each).
2. Parse the `SSHSIG` armor; require: magic `SSHSIG`, version 1, namespace
   `androdr-intel-release`, hash algorithm `sha512`, public key type
   `sk-ssh-ed25519@openssh.com`, public key equal to one of the **baked-in
   keys** (exact blob match, application string included).
3. Rebuild the SSHSIG signed data (`"SSHSIG" ‖ string(namespace) ‖
   string(reserved) ‖ string("sha512") ‖ string(SHA-512(release.json))`) and
   the FIDO message (`SHA-256(application) ‖ flags ‖ counter ‖
   SHA-256(signed data)`); verify the Ed25519 signature over it with
   BouncyCastle `Ed25519Signer`.
4. Require the authenticator flags to have **user-present (0x01) and
   user-verified (0x04)** set — a signature made without the fingerprint is
   refused.
5. Parse `release.json` (`ReleaseIndex.parse`); require `format == 1`, `version >= floor`, where
   `floor = max(persisted highest accepted version, BUILD_MIN_RELEASE_VERSION)`.
   - `version == floor` is accepted (no new publish yet — normal).
   - `version < floor` is refused (rollback).
   - On accept, persist `version` if higher (Preferences DataStore / existing
     settings store; written only after the manifests it covers were
     themselves verified, see 5.5).
6. Cache the `Verified` outcome inside the verifier for 10 minutes (same TTL
   as the ioc-data manifest today), so every consumer in one refresh — and the
   `ScanOrchestrator` bootstrap call — sees the same release. The verifier is
   a `@Singleton` used by both `SigmaRuleFeed` and `IocDataManifest`, so the
   bootstrap path is covered without rewiring it.

Baked-in keys: two `sk-ssh-ed25519@openssh.com` public keys (primary + backup)
as constants in `com.androdr.integrity.ReleaseKeys`. `BUILD_MIN_RELEASE_VERSION`
is generated at build time from the pinned submodule's `release.json`, so a
fresh install cannot be rolled back below the release that was current when
the APK was built.

### 5.5 App: wiring into the existing fetch paths

- `SigmaRuleFeed.fetchFromRepo(DEFAULT_BASE_URL, requireManifest = true)`:
  get `currentRelease()`; if null, load nothing (keep in-memory set). Fetch
  `rules.sha256`; its SHA-256 must equal `manifestHashes["rules.sha256"]`, else
  load nothing. Everything after that is unchanged. Custom URLs: untouched.
- `IocDataManifest.hashes()`: same, for `ioc-data.sha256`. A null release or a
  manifest-hash mismatch yields an empty map → existing fail-closed behaviour
  for every consumer.
- For the default repo the rule file list is the keys of the verified
  `rules.sha256`; the unsigned `rules.txt` is not read (it stays for custom
  URLs and old binaries). *(Corrected 2026-12-02: the first version said
  `rules.txt` could only omit files, "equivalent to blocking the network".
  It is not: blocking the network is visible as staleness, while a shortened
  `rules.txt` silently strips chosen rules on a feed that still reports
  success, and so can roll individual rules back.)*
- Every file the signed manifest lists must be fetched and match. One whose
  body never arrived (the fetcher returned null or threw; the size cap is
  indistinguishable from a transport failure) makes the feed's check
  `release_unreachable`: a transport failure is an outage, not an attack
  signal. One whose body arrived but hash-mismatches, is not a rule, or (for
  `ioc-data`) exceeds `maxChars` makes it `release_mismatch`, which wins when
  both happen in one refresh. The files that did verify still load, but the
  feed is not a success and the floor is not raised. The same holds for
  `ioc-data`: `IocDataManifest.verified` records each failure by kind in any
  consumer during a refresh, and `releaseCheck` reports it on the
  `public_repo_ioc` check (failures are reset as each refresh starts).
  *(Corrected 2026-12-03: an earlier ruling made an unfetchable listed file
  `release_mismatch`; owner residual I1 reclassified it as unreachable.)*

### 5.6 Visibility (G6, folds in #245)

- `FeedHealthRecorder` gains fixed-string failure reasons for the
  `sigma_rules` and `public_repo_ioc` rows (never exception text — #236 rule):
  - **Integrity class:** `signature_invalid` (bad or unparseable signature,
    unknown key, missing UV flag, wrong namespace or format),
    `rollback_refused` (`version < floor`), `release_mismatch` (a manifest's
    hash differs from the signed index, or a listed file's body arrived and
    failed verification).
  - **Outage class, normal staleness rules:** `release_unreachable` (index,
    signature, manifest or a listed file's body not fetchable).
- Every refusal fails closed immediately. Only the *alarm* waits, and its
  policy lives in the rule, not the app (revised 2026-12-02, final review:
  "emit facts, put policy in the rule"). The app emits two facts on the
  `device_auditor` record, both `raw_fact` ints in milliseconds:
  - `intel_integrity_failure_ms`: over the critical feeds, the longest
    current run of integrity-class failures, measured as the row's
    `lastAttemptAt` (the latest refresh that still failed) minus the run
    start; 0 when no integrity-class failure is current.
  - `intel_critical_failure_ms`: the same for failures of any kind since the
    last success; 0 when the feed's last write was a success.
  The run starts are kept per critical feed in `FailureRunTracker` (settings
  DataStore) and updated with the single feed_health write: the integrity run
  starts on an integrity-class reason, survives a change of code within the
  run, and is cleared by a success or any other failure; the any-failure run
  starts on the first failure after a success and is cleared only by a
  success. A stored start later than now (clock set back) restarts at now.
  Using `lastAttemptAt` rather than the audit's clock means a single failure
  left in the row does not alarm just because the next audit comes hours
  later, and a fresh install whose first refresh failed reads 0.
- androdr-114 fires on `intel_integrity_failure_ms >= 3600000` (1 h) or
  `intel_critical_failure_ms >= 129600000` (36 h). Reason for the hour:
  `raw.githubusercontent.com` caches each file separately for a few minutes
  after every legitimate publish, and that skew hits the index/signature pair
  as well as the manifests. A phone can be served a new `release.json` with
  the old `release.json.sig` (`signature_invalid`); after a restart, a stale
  edge can serve the older signed index below the raised floor
  (`rollback_refused`); and a manifest can differ from the index
  (`release_mismatch`). Waiting loses no protection, because nothing
  unverified is ever *accepted*. 36 h is three missed 12 h cycles.
  - *(History. The first version alarmed on `signature_invalid` /
    `rollback_refused` at once and escalated a mismatch after 2 consecutive
    refresh cycles; the second kept a 1 h constant in Kotlin and set a
    boolean `intel_integrity_failure`, beside `intel_stale_feed_count` /
    `intel_stale_critical_count`. The stale counts used the failure streak,
    so three manual refreshes minutes apart, or a fresh install's first
    failed refresh, raised a false alarm. All three fields were replaced
    before release.)*
- Build #245 as androdr-114 (`device_auditor` / `device_posture`, capped
  medium), authored, bundled, and mirrored to the submodule per convention.

### 5.7 Accepted residuals

1. **Freeze at current content.** With no expiry, an attacker who controls the device's network path while the
phone is already current can serve that same signed release forever; the phone
keeps correct content but silently misses later publishes. This is
indistinguishable from "the owner hasn't published". Owner accepted this
trade on 2026-12-02 in exchange for signing only when content changes.
Rollback below the current version and forgery are both prevented.
2. **Signed but never shipped.** Signing happens on the PR branch, so a
   signed `release.json` for content that never reached `main` (abandoned,
   reverted, re-signed after rebase) stays publicly copyable. Until the next
   real publish, an attacker controlling the channel could serve it. Because
   versions are signing timestamps, the next real publish supersedes it on
   every phone. Mitigations: sign only after reviews pass; if signed content
   is later found to be bad, publish a fresh signed release immediately (a
   no-content-change re-sign is enough).
3. **Key compromise needs an app release.** Two keys are baked in and there
   is no on-line way to withdraw one. A lost key is covered (G4); a key
   believed compromised is removed by shipping an app build without it.
   Compromise requires the physical YubiKey plus a matching fingerprint (or
   PIN fallback), so this is accepted rather than adding a key-list
   mechanism.
4. **Alternating tampering and dropped connections delays the alarm.** An
   on-path attacker who alternates tampered responses with dropped
   connections (`release_unreachable`) resets the 1 h integrity run each
   time, so the integrity branch never fires. The any-failure run is not
   reset by an outage, so the 36 h branch of androdr-114
   (`intel_critical_failure_ms`) still fires: the alarm is delayed to about
   36 h, not suppressed. Content is never accepted
   meanwhile: every refusal fails closed.

## 6. Rollout (safe ordering)

1. Owner generates the two `ed25519-sk` keys (primary + backup YubiKey;
   documented commands, `-O verify-required`). Public keys go into
   `validation/allowed_signers` (rules) and `ReleaseKeys` (app).
2. Rules-repo PR: signing tool, `allowed_signers`, CI step, first signed
   `release.json` (`version` = the signing time in UTC seconds, 5.1). Gate
   green, merged. Old binaries unaffected.
3. AndroDR PR: verifier, wiring, health reasons, #245 finding, tests, submodule
   bump to the signed `main` commit. CI green.
4. v1.0 release build — release builds are gated on the pinned submodule
   commit being on rules `main` (ancestor check in the release workflow), so
   an APK can never bake a `BUILD_MIN_RELEASE_VERSION` from an unmerged,
   re-signable branch → full release battery (emulators + F916B clean install +
   adversary emulation with new fixtures for signature failure, rollback, and
   unsigned manifest) → Play.

From step 2 onward every rules/IOC merge needs the owner's signature.

## 7. Tests and gates (regression policy)

AndroDR unit tests:
- Verifier: valid signature (real fixture made with an `ed25519-sk` key);
  each byte-flip of `release.json` → refused; wrong namespace; non-baked key;
  `sk` flags without UV → refused; non-`sk` `ssh-ed25519` key → refused;
  `format != 1`; `version < floor` refused; `version == floor` accepted;
  truncated/oversized/garbled armor.
- Wiring: manifest whose hash ≠ release entry → no rules / no ioc-data;
  null release → existing in-memory rules kept, health reason recorded.
- Cross-checks against the pinned submodule (siblings of
  `RuleManifestIntegrityTest`): `release.json` signature verifies with the
  app's baked keys; its hashes match the submodule's manifests;
  `validation/allowed_signers` == `ReleaseKeys`; `BUILD_MIN_RELEASE_VERSION`
  equals the submodule's version.
- Fixtures (as built): a test-only Kotlin signer (`TestSkSigner`, BouncyCastle
  Ed25519 emitting the `sk-ssh-ed25519` SSHSIG wire format) makes genuine
  signatures with chosen flags and fields, including the no-UV negative case;
  OpenSSH's `sk-dummy` provider was not needed. Real YubiKey signatures
  (`release-sig/`: the first signed release, primary key, and the backup
  key's public key) guard against the test signer and the verifier sharing a
  misreading of the format.

Rules repo: `release-signature` job (5.3), with a negative self-test (tampered
copy must fail verify).

Adversary harness: fixtures for unsigned / tampered / rolled-back / mismatched
releases, asserting fail-closed and the feed_health reason. An unsigned release
(missing `.sig`) is `release_unreachable`, an outage, not an integrity failure;
on a first occurrence androdr-114 does not fire for any of them (5.6).

## 8. Left to the builder

- Exact file layout of the signing tool (shell vs Python) and its prompts.
- Where the floor version is persisted (DataStore vs existing settings store).
- Docs: CLAUDE.md manifest sections rewritten to include signing;
  `docs/ARCHITECTURE.md` integrity section; rules-repo README "how to publish".
