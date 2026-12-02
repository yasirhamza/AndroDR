# Signed Intel Releases Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The app uses default-repo rules and `ioc-data` only when covered by an owner-signed, non-rolled-back `release.json`, signed on a FIDO2 YubiKey with fingerprint verification.

**Architecture:** The rules repo gains `release.json` (version + SHA-256 of `rules.sha256` and `ioc-data.sha256`) and `release.json.sig` (OpenSSH SSHSIG, `sk-ssh-ed25519`). A rules-repo CI job verifies it before merge. In the app, one `SignedReleaseVerifier` singleton checks the signature against two baked-in keys and a persisted version floor. `SigmaRuleFeed` and `IocDataManifest` then accept a manifest only if its hash matches the verified index. Failures go to `feed_health` with fixed reason codes, and a new device-posture rule surfaces them.

**Tech Stack:** Kotlin, Hilt, DataStore Preferences, BouncyCastle `bcprov-jdk18on` 1.85 (`Ed25519Signer`), OpenSSH 9.6 `ssh-keygen -Y`, Python 3 (signing tool), GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-02-signed-intel-releases-design.md` (approved 2026-12-02). Read it before any task.

## Global Constraints

- Signature: SSHSIG, namespace `androdr-intel-release`, hash `sha512`, key type `sk-ssh-ed25519@openssh.com`; authenticator flags must include UP `0x01` **and** UV `0x04`.
- `release.json`: `{"format":1,"version":<int>,"manifests":{"rules.sha256":"<hex>","ioc-data.sha256":"<hex>"}}`; app rejects `format != 1`.
- `version` = `max(now_utc_seconds, main_version + 1)`; app accepts `version >= floor`, refuses `version < floor`; `floor = max(persisted, BuildConfig.MIN_RELEASE_VERSION)`.
- Size caps: `release.json` and `release.json.sig` ≤ 4096 bytes each.
- Verifier cache TTL 10 minutes.
- Failure reason strings, exactly: `signature_invalid`, `rollback_refused` (security class); `release_unreachable`, `release_mismatch` (outage class). A `release_mismatch` that persists for 2 consecutive refresh cycles is escalated to security class.
- No fallback to unsigned default-repo content. Custom rule URLs and third-party mirror feeds are untouched.
- Two keys (primary + backup) in `ReleaseKeys`; both appear in rules `validation/allowed_signers` with principal `androdr-release` and `namespaces="androdr-intel-release"` (allowed_signers has no `verify-required` option; UV is enforced from the signature flags in CI and the app).
- New device-posture rule is capped at `level: medium`.
- Never hand-roll Ed25519. Use BouncyCastle `org.bouncycastle.crypto.signers.Ed25519Signer`.
- Owner-only steps (key generation, signing) are marked **[OWNER]**. Agents never run `ssh-keygen -Y sign` with a real key.
- Rules-repo changes follow the CLAUDE.md safe ordering: branch → AndroDR submodule bump → AndroDR CI green → merge rules → re-point submodule.

## Review Focus

1. **Armor with CRLF line endings or trailing whitespace** (a copy that went through Windows tooling): the verifier must either parse it or refuse cleanly with `signature_invalid`, never crash. *Test added in Task 3.*
2. **`release.json` served with a UTF-8 BOM or re-serialised JSON** (same fields, different bytes): the signature is over bytes, so it must be refused. *Test added in Task 3.*
3. **First run after install with no network**: floor = build minimum, no persisted value, no remote content. The bundled rules must still load, and the result must not count as a security alarm. *Test added in Task 4.*
4. **Process killed between accepting a release and persisting the floor**: the next run must not accept anything below what was already accepted *and persisted*. The floor is written only after both manifests verified. *Test added in Task 4.*
5. **Publish happening mid-refresh** (index from commit N+1, manifest from commit N): this must be `release_mismatch` (outage class), keep the previous in-memory rules, and escalate only on the second consecutive cycle. *Test added in Task 6.*

---

## Part 0 — Keys [OWNER]

### Task 0: Generate the two release keys

- [ ] **Step 1 [OWNER]: Primary key** (Bio YubiKey plugged in)

```bash
ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:androdr-release \
  -C androdr-release-primary -f ~/.ssh/id_ed25519_sk_androdr_release
```
Expected: asks for PIN/fingerprint, writes the handle and a `.pub` file.

- [ ] **Step 2 [OWNER]: Backup key** (second YubiKey): the same command with `-C androdr-release-backup -f ~/.ssh/id_ed25519_sk_androdr_release_backup`. Store this YubiKey away from the primary afterwards. `-O resident` keeps the key on the YubiKey itself, so a lost or wiped laptop is recoverable: on any machine, `ssh-keygen -K` (PIN + touch) re-creates the handle files from the YubiKey.

- [ ] **Step 3: Record the public keys.** The agent copies both `.pub` lines (public, safe to read) into the plan's working notes for Tasks R1 and 4.

---

## Part A — Rules repo (`android-sigma-rules`, branch `feat/signed-releases`)

Work in a clone of the rules repo (not the pinned submodule checkout).

### Task R1: Signing tool + allowed signers

**Files:**
- Create: `scripts/sign-release.py`
- Create: `validation/allowed_signers`
- Create: `validation/release_index.py` (shared by the tool and CI)
- Test: `validation/tests/test_release_index.py`

**Interfaces:**
- Produces: `release_index.build(main_version: int, now: int, rules_manifest: bytes, ioc_manifest: bytes) -> bytes` (canonical JSON: `json.dumps(obj, indent=2, sort_keys=False) + "\n"`, key order `format, version, manifests`, manifests key order `rules.sha256, ioc-data.sha256`); `release_index.check(index_bytes: bytes, rules_manifest: bytes, ioc_manifest: bytes) -> list[str]` (list of problems, empty = ok).
- `allowed_signers` lines: `androdr-release namespaces="androdr-intel-release" <keytype> <base64> <comment>` (superseded 2026-12-02: verify-required is not an allowed_signers option).

- [ ] **Step 1: Write failing tests** in `test_release_index.py`:
  - `test_version_is_now_when_ahead`: `build(100, 5000, b"a", b"b")` → version `5000`.
  - `test_version_bumps_when_clock_behind`: `build(9000, 5000, …)` → version `9001`.
  - `test_hashes_are_sha256_of_bytes`: manifests equal `hashlib.sha256(b"a").hexdigest()` etc.
  - `test_check_flags_stale_manifest`: `check(build(…, b"a", b"b"), b"a2", b"b")` returns one problem naming `rules.sha256`.
  - `test_check_rejects_format_2`.
- [ ] **Step 2:** `python3 -m pytest validation/tests/test_release_index.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3:** Implement `release_index.py`.
- [ ] **Step 4:** Rerun. Expected: PASS.
- [ ] **Step 5: Implement `scripts/sign-release.py`** following spec §5.2 steps 1–6. Arguments: `--key PATH` (default `~/.ssh/id_ed25519_sk_androdr_release`). Before signing, it regenerates both manifests with the exact CLAUDE.md commands and prints the version, the changed delivered files vs `origin/main` (`git diff --stat origin/main -- rules.txt $(cat rules.txt) ioc-data/`), and both hashes; requires typed `y`. It signs with `ssh-keygen -Y sign -f KEY -n androdr-intel-release release.json`, then self-verifies with `ssh-keygen -Y verify -f validation/allowed_signers -I androdr-release -n androdr-intel-release -s release.json.sig < release.json`. It stages but does not commit. If `origin/main:release.json` is absent, `main_version = 0`.
- [ ] **Step 6:** Write `validation/allowed_signers` with both Task 0 keys.
- [ ] **Step 7: Commit** `feat(release): signing tool, release index, allowed signers`.

### Task R2: CI job `release-signature`

**Files:**
- Modify: `.github/workflows/validate.yml` (new job, included in the `validate` check like the existing jobs)
- Create: `validation/check-release.py`
- Test: `validation/tests/test_check_release.py`

**Interfaces:**
- Consumes: `release_index.check` (Task R1).
- `check-release.py --base-ref REF`: exit 1 with `::error::` lines on any problem.

- [ ] **Step 1: Write failing tests** (they drive `check-release.py` against a temp git repo):
  - `test_unchanged_delivery_needs_no_bump`: PR touching only `README.md` passes with `release.json` unchanged.
  - `test_rule_change_without_bump_fails`: a changed `rules/…yml` plus an unchanged `release.json` fails with `version must exceed base`.
  - `test_equal_version_fails`.
  - `test_stale_manifest_hash_fails`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement `check-release.py`. "Delivered content" = files in `rules.txt`, `ioc-data/*.yml`, `rules.sha256`, `ioc-data.sha256`, `release.json`.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5: Add the workflow job.** Steps: checkout with `fetch-depth: 0`; `python3 validation/check-release.py --base-ref origin/${{ github.base_ref || 'main' }}`; `ssh-keygen -Y verify -f validation/allowed_signers -I androdr-release -n androdr-intel-release -s release.json.sig < release.json`; negative self-test: `printf ' ' >> /tmp/r.json` on a copy and assert that verify exits non-zero. SHA-pin any new action (repo convention).
- [ ] **Step 6: Commit** `ci(release): verify release.json signature and version bump`.

### Task R3: First signed release [OWNER]

- [ ] **Step 1 [OWNER]:** On `feat/signed-releases`, run `python3 scripts/sign-release.py`, check the summary, type `y`, scan a fingerprint.
- [ ] **Step 2:** Agent commits `release.json`, `release.json.sig` with `feat(release): first signed release index` and pushes the branch. Open the rules PR (`Closes` nothing; references AndroDR #238). **Do not merge** until Task 9.
- [ ] **Step 3:** Confirm that the `validate` check is green on the PR.

Also add a README section "Publishing" (sign last, after reviews; re-sign after a rebase; publish a fresh signature immediately if signed content turns out to be bad) in this commit.

---

## Part B — AndroDR (worktree `/home/yasir/AndroDR-wt-signing`, branch `feat/238-signed-releases` from `main`)

Run all Gradle commands in the worktree with the JDK 21 one-liner from `reference_local_jdk`. Delete `app/build/test-results` before reading test results.

### Task 3: SSHSIG `sk-ssh-ed25519` verifier (pure)

**Files:**
- Modify: `gradle/libs.versions.toml` (no change to version), `app/build.gradle.kts` (add `implementation(libs.bouncycastle.bcprov)` with the same `strictly` constraint as the test dependency; add a ProGuard keep only if R8 strips `Ed25519Signer`; verify in Task 10)
- Create: `app/src/main/java/com/androdr/integrity/SshSig.kt`
- Create: `app/src/test/resources/release-sig/` fixtures + `README.md` explaining how they were made
- Create: `tools/release-sig-fixtures/make-fixtures.sh` (builds OpenSSH 9.6p1 `regress/misc/sk-dummy` and signs fixtures via `SSH_SK_PROVIDER`)
- Test: `app/src/test/java/com/androdr/integrity/SshSigTest.kt`

**Interfaces:**
- Produces:
  ```kotlin
  object SshSig {
      sealed interface Result { data object Valid : Result; data class Invalid(val why: String) : Result }
      /** [allowedKeys]: raw SSH public key blobs (the base64-decoded .pub middle field). */
      fun verify(armored: String, message: ByteArray, namespace: String, allowedKeys: List<ByteArray>): Result
  }
  ```
  `Invalid.why` is a fixed internal string for logs; it never reaches the UI.

- [ ] **Step 1: Make the fixtures.** Run `make-fixtures.sh`. With an `sk-dummy` key (application `ssh:androdr-release`) it produces:
  - `msg.json` (a sample release index);
  - `good.sig` (flags UP|UV);
  - `no_uv.sig` (UP only);
  - `wrong_ns.sig` (namespace `other`);
  - `plain_ed25519.sig` (non-sk `ssh-ed25519` key);
  - `dummy.pub`, `other.pub`.

  It also writes `yubikey.sig` + `yubikey.pub`, copied from Task R3's real `release.json.sig`/`release.json`/primary `.pub` (the real-hardware fixture).
- [ ] **Step 2: Write failing tests** in `SshSigTest`:
  - `valid sk signature verifies` (good.sig, dummy key) → `Valid`
  - `real yubikey signature verifies` → `Valid`
  - `missing user-verified flag is refused` (no_uv.sig) → `Invalid`
  - `wrong namespace is refused` → `Invalid`
  - `non-sk ed25519 key is refused` → `Invalid`
  - `key not in allowed list is refused` (allowed = other.pub) → `Invalid`
  - `any single byte flip in message is refused` (loop over every byte of msg.json) → all `Invalid`
  - `BOM-prefixed message is refused` (Review Focus 2)
  - `CRLF armor does not crash` (good.sig with `\r\n`) → returns `Valid` or `Invalid`, no throw (Review Focus 1)
  - `truncated, empty and garbage armor are refused without throwing`
- [ ] **Step 3:** Run `./gradlew testDebugUnitTest --tests com.androdr.integrity.SshSigTest`. Expected: FAIL (unresolved `SshSig`).
- [ ] **Step 4: Implement `SshSig.verify`.** Parse the armor between `-----BEGIN SSH SIGNATURE-----` / `-----END SSH SIGNATURE-----` (ignore `\r`). Wire format per OpenSSH `PROTOCOL.sshsig` and `PROTOCOL.u2f`:
  - Blob: `"SSHSIG"` ‖ u32 version(=1) ‖ string pubkey ‖ string namespace ‖ string reserved ‖ string hash_alg ‖ string signature.
  - Require pubkey type `sk-ssh-ed25519@openssh.com`, pubkey blob ∈ `allowedKeys`, namespace match, hash_alg `sha512`.
  - Signature string: string `"sk-ssh-ed25519@openssh.com"` ‖ string ed25519sig(64) ‖ byte flags ‖ u32 counter. Require `flags and 0x05 == 0x05`.
  - Signed data `D` = `"SSHSIG"` ‖ string namespace ‖ string reserved ‖ string `"sha512"` ‖ string SHA-512(message).
  - Ed25519 message = SHA-256(application) ‖ flags ‖ counter(BE u32) ‖ SHA-256(D); the application comes from the pubkey blob. Verify with `Ed25519Signer`.
  - Every length read is bounds-checked; any parse failure → `Invalid`.
- [ ] **Step 5:** Rerun. Expected: PASS.
- [ ] **Step 6: Commit** `feat(integrity): SSHSIG sk-ed25519 verifier (#238)`.

### Task 4: Release index + `SignedReleaseVerifier`

**Files:**
- Create: `app/src/main/java/com/androdr/integrity/ReleaseKeys.kt` (two `.pub` lines from Task 0 + `fun blobs(): List<ByteArray>`)
- Create: `app/src/main/java/com/androdr/integrity/ReleaseIndex.kt`
- Create: `app/src/main/java/com/androdr/integrity/SignedReleaseVerifier.kt`
- Create: `app/src/main/java/com/androdr/integrity/ReleaseFloorStore.kt` (interface + DataStore impl, key `intel_release_floor` in the existing Preferences DataStore)
- Modify: `app/src/main/java/com/androdr/di/AppModule.kt` (bind `ReleaseFloorStore`)
- Modify: `app/build.gradle.kts` (`buildConfigField("long", "MIN_RELEASE_VERSION", "<value>L")`, read at configuration time from `third-party/android-sigma-rules/release.json`'s `version`; fail the build if the file is missing or unparseable)
- Test: `app/src/test/java/com/androdr/integrity/SignedReleaseVerifierTest.kt`, `ReleaseIndexTest.kt`

**Interfaces:**
- Consumes: `SshSig.verify`, `RemoteText` (`com.androdr.ioc`), `RULES_REPO_BASE_URL`.
- Produces:
  ```kotlin
  data class ReleaseIndex(val version: Long, val manifestHashes: Map<String, String>)   // ReleaseIndex.parse(bytes): ReleaseIndex? (null = format != 1 or malformed)
  enum class IntegrityReason(val code: String) {
      SIGNATURE_INVALID("signature_invalid"), ROLLBACK_REFUSED("rollback_refused"),
      RELEASE_UNREACHABLE("release_unreachable"), RELEASE_MISMATCH("release_mismatch");
      val securityClass: Boolean get() = this == SIGNATURE_INVALID || this == ROLLBACK_REFUSED
  }
  sealed interface ReleaseOutcome { data class Verified(val index: ReleaseIndex) : ReleaseOutcome; data class Refused(val reason: IntegrityReason) : ReleaseOutcome }
  interface ReleaseFloorStore { suspend fun get(): Long; suspend fun raiseTo(version: Long) }  // raiseTo never lowers
  @Singleton class SignedReleaseVerifier(remote: RemoteText, floorStore: ReleaseFloorStore, keys: List<ByteArray>, buildMin: Long, clock: () -> Long) {
      suspend fun current(): ReleaseOutcome            // cached 10 min (only Verified is cached)
      /** Returns null when [manifestBody]'s SHA-256 matches the verified index, else the reason to record. */
      fun checkManifest(index: ReleaseIndex, name: String, manifestBody: String): IntegrityReason?
      suspend fun commit(index: ReleaseIndex)         // raises the floor; call only after both manifests matched
  }
  ```
  `@Inject constructor` uses `SafeRemoteText` with a 4096-byte cap, `ReleaseKeys.blobs()`, `BuildConfig.MIN_RELEASE_VERSION`, `System::currentTimeMillis`.

- [ ] **Step 1: Write failing tests** (fake `RemoteText`, in-memory floor store, the Task 3 sk-dummy fixtures as keys):
  - `valid index and signature verifies`
  - `index unreachable gives release_unreachable` (either file null)
  - `oversized index refused` (> 4096 bytes → `release_unreachable`, never parsed)
  - `bad signature gives signature_invalid`
  - `format 2 gives signature_invalid` (a signed but unknown format is refused)
  - `version below floor gives rollback_refused`
  - `version equal to floor is accepted`
  - `floor is max of persisted and build minimum`
  - `fresh install offline is unreachable not security` (Review Focus 3): no persisted floor, null fetch → `Refused(RELEASE_UNREACHABLE)`, `securityClass == false`
  - `floor is not raised by current, only by commit` (Review Focus 4): call `current()` → Verified(v=50); assert that `floorStore.get()` is still the old value; `commit` → 50
  - `verified result cached for 10 minutes, refused never cached`
  - `checkManifest matches sha256 of utf8 body`, `checkManifest mismatch gives release_mismatch`
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. Fetch order: index then signature; size check before parsing.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5: Commit** `feat(integrity): signed release verifier with rollback floor (#238)`.

### Task 5: Wire into `SigmaRuleFeed` and `IocDataManifest`

**Files:**
- Modify: `app/src/main/java/com/androdr/sigma/SigmaRuleFeed.kt` (inject `SignedReleaseVerifier`; default repo only)
- Modify: `app/src/main/java/com/androdr/ioc/IocDataManifest.kt` (`hashes()`)
- Test: `app/src/test/java/com/androdr/sigma/SigmaRuleFeedSignedReleaseTest.kt`, extend `app/src/test/java/com/androdr/ioc/IocDataManifestTest.kt`

**Interfaces:**
- Consumes: Task 4 API.
- Produces: `SigmaRuleFeed.lastIntegrity: IntegrityReason?` and `IocDataManifest.lastIntegrity: IntegrityReason?` (`@Volatile`, null = verified OK this fetch; set by each fetch). The `commit(index)` call happens in `IntelRefresher` after both feeds report null (Task 6). Neither feed commits itself.
- `SigmaRuleFeed`'s `fetchFromRepo` becomes `suspend`, or the default-repo path calls the verifier via its own suspend entry point. The non-default (custom URL) path is unchanged.

- [ ] **Step 1: Write failing tests:**
  - Rules: `refused release loads no default-repo rules`; `rules.sha256 not matching index loads no rules and sets release_mismatch`; `matching release loads rules as before`; `custom URL rules still load when default release refused`.
  - IOC: `refused release yields empty hashes and verified() returns null`; `ioc-data.sha256 mismatch sets release_mismatch`; `matching release verifies files as before`.
  - All existing `IocDataManifestTest`, `ResolverIocDataVerificationTest` and `SigmaRuleFeed*` tests are updated to supply a verifier fake that returns `Verified` with matching hashes. Their assertions stay unchanged.
- [ ] **Step 2:** Run the touched test classes. Expected: new tests FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `./gradlew testDebugUnitTest`. Expected: all PASS.
- [ ] **Step 5: Commit** `feat(integrity): rules and ioc-data require the signed release (#238)`.

### Task 6: Feed-health reasons, floor commit, mismatch escalation

**Files:**
- Modify: `app/src/main/java/com/androdr/ioc/FeedHealthRecorder.kt` (add `suspend fun recordIntegrityFailure(feedId: String, reason: IntegrityReason)`, which writes `lastError = reason.code` and increments the streak; the existing `record` stays as is)
- Modify: `app/src/main/java/com/androdr/ioc/IntelRefresher.kt` (after `refreshSigmaRules` and `refreshPublicRepoIoc`: for each feed with non-null `lastIntegrity`, call `recordIntegrityFailure` so it overrides the generic "empty result"; if both are null and both used the same `Verified` index, call `verifier.commit(index)`)
- Create: `app/src/main/java/com/androdr/integrity/IntegrityStatus.kt`: `fun isSecurityFailure(rows: List<FeedHealth>): Boolean`. True if any critical row's `lastError` is `signature_invalid` or `rollback_refused`, or is `release_mismatch` with `consecutiveFailures >= 2`.
- Test: extend `IntelRefresherTest`, `FeedHealthRecorderTest`; new `IntegrityStatusTest`

- [ ] **Step 1: Write failing tests:**
  - `signature failure recorded with fixed code not exception text`
  - `floor committed only when both feeds verified`
  - `no commit when ioc-data mismatched`
  - `mismatch once is not a security failure`; `mismatch on two consecutive cycles is a security failure` (Review Focus 5)
  - `mid-publish mismatch keeps previous in-memory rules` (Review Focus 5): prior `setRemoteRules` set survives a refresh that ends in `release_mismatch`
  - `rollback is a security failure on first occurrence`
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `./gradlew testDebugUnitTest`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(feed-health): integrity reasons, floor commit, mismatch escalation (#238)`.

### Task 7: Stale-intel + integrity finding (#245)

This is the safe-ordering case: a new field plus a new rule. The rule and taxonomy edit go to the Part A rules branch (`feat/signed-releases`, re-signed afterwards), and the bundled copy goes to `res/raw`.

**Files:**
- Modify: `app/src/main/java/com/androdr/scanner/DeviceAuditor.kt` (inject `FeedHealthDao`; compute fields)
- Modify: `app/src/main/java/com/androdr/data/model/DeviceTelemetry.kt` (`intelStaleFeedCount: Int`, `intelStaleCriticalCount: Int`, `intelIntegrityFailure: Boolean`; `toFieldMap` keys `intel_stale_feed_count`, `intel_stale_critical_count`, `intel_integrity_failure`)
- Create (rules branch): `device_auditor/androdr_NNN_intel_integrity.yml`, with NNN = next id not used and not in `validation/retired-rule-ids.txt` (currently 114 if free). Detection: `intel_integrity_failure: true` OR `intel_stale_critical_count|gte: 1`; `level: medium`; `category: device_posture`. Shape and `display`/`remediation` modelled on `androdr_047`. Remediation copy: "AndroDR could not verify its latest threat intelligence. Connect to a trusted network and tap Update in Settings. If this persists on several networks, report it at the AndroDR issue tracker."
- Modify (rules branch): `validation/logsource-taxonomy.yml` (three fields under `device_auditor`, status `active`); `rules.txt`; regenerate `rules.sha256`
- Create: `app/src/main/res/raw/sigma_androdr_NNN_intel_integrity.yml` (byte-identical mirror)
- Test: extend `DeviceAuditorTest`; add Gate-4 fixtures for the rule per repo convention

- [ ] **Step 1: Write failing tests:**
  - `integrity failure sets intel_integrity_failure`
  - `stale critical feed counted with STALE_CRITICAL_MS threshold`
  - `fresh feeds give zero counts and false`
  - Rule fixtures: fires on `true`; fires on `count 1`; silent on `false/0`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement the auditor fields. Reuse `FeedHealthRecorder.isStale` and `IntegrityStatus.isSecurityFailure` (no duplicated thresholds).
- [ ] **Step 4:** Add the rule + taxonomy + mirror; bump the submodule pointer to the rules branch commit.
- [ ] **Step 5:** Run `./gradlew testDebugUnitTest detekt lintDebug`. Expected: PASS, including `LogsourceTaxonomyCrossCheckTest`, `DetectionFieldCrossCheckTest`, `RuleManifestIntegrityTest` and `BundledRulesSchemaCrossCheckTest`.
- [ ] **Step 6: Commit** `feat(posture): stale and unverifiable intel finding (#238, closes #245)`.
- [ ] **Step 7 [OWNER]:** Re-sign the rules branch (`sign-release.py`), because `rules.sha256` changed. The agent commits and pushes, then bumps the submodule pointer again.

### Task 8: Cross-checks against the pinned submodule

**Files:**
- Create: `app/src/test/java/com/androdr/integrity/ReleaseSignatureIntegrityTest.kt`

- [ ] **Step 1: Write the tests** (same `repoRoot()` pattern as `RuleManifestIntegrityTest`):
  - `pinned release json verifies with baked keys` (`SshSig.verify` with `ReleaseKeys.blobs()`)
  - `pinned release hashes match pinned manifests`
  - `allowed_signers equals ReleaseKeys` and `pinned release signature has UP and UV flags`
  - `BuildConfig MIN_RELEASE_VERSION equals pinned release version`
- [ ] **Step 2:** Run against the current pin. Expected: PASS. Then break each one locally (edit one byte of a copy of `rules.sha256` in a temp dir passed via a test seam; swap one key in a temp allowed_signers copy) and confirm it FAILS. Revert.
- [ ] **Step 3: Commit** `test(integrity): pinned release cross-checks (#238)`.

### Task 9: Release gate, docs, adversary fixtures

**Files:**
- Modify: `.github/workflows/release.yml`: after checkout, add a step that fails unless `git -C third-party/android-sigma-rules merge-base --is-ancestor HEAD origin/main` (fetch the rules `main` first).
- Modify: `CLAUDE.md`: in the manifest sections, every rules/ioc-data change now ends with `sign-release.py`, and the safe ordering gains "owner signs on the branch, before step 2".
- Modify: `docs/ARCHITECTURE.md`: integrity section (one paragraph + the reason codes).
- Create: adversary-harness fixtures under `test-adversary/` for: an unsigned index (sig missing), a tampered index, a rolled-back index, a mismatched manifest. Each asserts fail-closed behaviour plus the integrity finding (or its absence for mismatch). Follow the existing fixture format in `test-adversary/fixtures/`.

- [ ] **Step 1:** Implement all three.
- [ ] **Step 2:** `actionlint .github/workflows/release.yml` (if installed) and a dry-run of the harness for the four fixtures in `--load` mode. Expected: each passes.
- [ ] **Step 3: Commit** `docs+ci: signed release workflow, release gate, adversary fixtures (#238)`.
- [ ] **Step 4: Open the AndroDR PR** (`Closes #238`, `Closes #245`) with the submodule pinned to the signed rules branch. Run the 4-agent review ceremony. Wait for `ci-success` to be green.
- [ ] **Step 5:** Merge the rules PR (its `validate` check is green). Re-point the submodule at the rules `main` merge commit; push; wait for green; merge the AndroDR PR.

### Task 10: v1.0 release

- [ ] **Step 1:** Set `versionName = "1.0.0"` in `app/build.gradle.kts`. Build `assembleRelease` locally and confirm that R8 kept `Ed25519Signer`: the release APK verifies the pinned fixture on device (debug log line `SignedReleaseVerifier: verified version=…`).
- [ ] **Step 2: Full release battery** (standing policy): emulators + physical F916B clean install (no `-g`) + adversary emulation `--load` including the Task 9 fixtures; 955/1021 → 1.0 upgrade path keeps rules loading.
- [ ] **Step 3:** Report the battery results to the owner. The release tag, the AAB and the Play upload are owner steps, as before.
