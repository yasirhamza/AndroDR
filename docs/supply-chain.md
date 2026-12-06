# Supply Chain Security Posture

Design: `docs/superpowers/specs/2026-07-15-supply-chain-security-design.md`
(issue #252). This document is the operational reference: what each layer
guarantees, how to triage findings, and how to verify artifacts.

**What this posture is:** a strong, auditable guarantee about *known*
problems plus tamper-evidence on every input and output. It is **not** a
claim that the codebase is vulnerability-free — no scanner knows
undisclosed CVEs, and real supply chain attacks (compromised action tags,
maintainer takeovers, typosquats) don't appear in vulnerability databases
at all. Each layer below exists to make one class of those attacks either
evident or blocking.

## The seven layers

| # | Layer | Mechanism | Where |
|---|-------|-----------|-------|
| 1 | Dependency integrity | Gradle checksum verification (sha256) | `gradle/verification-metadata.xml` |
| 2 | Dependency vulns (SCA) | dependency-review PR gate + Dependabot | `ci.yml`, `.github/dependency-review-config.yml`, `.github/dependabot.yml` |
| 3 | CI/build hardening | All actions SHA-pinned; least-privilege tokens | `.github/workflows/*.yml` |
| 4 | Release integrity | CI-release-key-signed APK (pinned cert digest) + CycloneDX SBOM + SLSA provenance | `release.yml` |
| 5 | First-party SAST | CodeQL `java-kotlin`, PRs + weekly | `codeql.yml` |
| 6 | Outbound-leak guard | Tracked-path denylist CI job | `.github/tracked-path-denylist.txt` + `.github/scripts/check-tracked-paths.sh` |
| 7 | Intel integrity (1.0.0+) | Offline hardware-key-signed `release.json` over the rules and ioc-data manifests, with a rollback floor | `app/src/main/java/com/androdr/integrity/`, rules repo `release.json` |

## SCA policy and triage (layer 2)

The PR gate (`dependency-review` job in `ci.yml`) is **delta-only**: it
fails a PR that *introduces or bumps* a dependency with a known
Critical/High advisory. It does not re-flag CVEs already in the tree, so
unfixable transitive advisories never wedge unrelated PRs.

Blocking is enforced through the required `ci-success` check: the job runs
whenever Gradle files change (the `deps` path bucket) and is skipped —
which counts as pass — otherwise, like every other path-filtered gate in
`ci.yml`.

Triage decision tree for a red `dependency-review`:

1. **A fixed version exists** → bump to it (or pick another library).
2. **No fix exists and the code path is unreachable/unused** → add the
   GHSA id to `allow-ghsas` in `.github/dependency-review-config.yml`
   with a comment: reason + review-by date. Re-review on that date.
3. **No fix exists and it's reachable** → treat as a real finding; don't
   suppress it to get a PR through.

The **standing tree** (advisories already shipped) is Dependabot's job:
fixable → grouped monthly update PRs (act); unfixable → Security-tab
alerts (tracked, non-blocking). That split *is* the "block fixable, warn
on the rest" policy — GitHub-native tooling has no per-CVE fixability
flag on a full-tree gate.

## Action pinning (layer 3)

Every `uses:` in every workflow is pinned to a full commit SHA with a
`# vX.Y.Z` comment. Dependabot's `github-actions` ecosystem updates the
SHAs monthly and preserves the comments. **Never add an action pinned to
a tag or branch** — a mutable tag is exactly the March 2025
`tj-actions/changed-files` attack vector. **Never use
`pull_request_target` with a checkout of the PR head** — it runs with
secrets against attacker-controlled content; if a workflow ever needs
secrets against PR content, use the two-workflow artifact hand-off
pattern instead. The Gradle wrapper jar is tamper-checked too:
gradle/actions/setup-gradle v4 validates all wrapper jars by default
(validate-wrappers: true) in every job that uses it.

## Release integrity (layer 4) — verifying a release

Every release published by `release.yml` since the July 2026 cutover
(#252) carries three artifacts: the signed APK, `bom.json` (CycloneDX
SBOM), and a provenance attestation stored in the repo's attestation log.
To verify a downloaded APK (requires `gh` ≥ 2.49):

    # Provenance: proves this exact file was built by release.yml in this
    # repo at a specific commit (SLSA build attestation). This is the
    # authenticity anchor.
    gh attestation verify app-release.apk --repo yasirhamza/AndroDR

    # Signature: proves it's signed with the AndroDR CI release key.
    apksigner verify --print-certs app-release.apk

GitHub releases are signed with a **dedicated CI release key** that exists
only for this purpose; the **Play upload key is never stored in CI** (and
Google holds the actual app-signing key behind Play App Signing, a third
key). `release.yml` pins the CI key's certificate SHA-256 digest — a build
signed with any other key fails CI. Play-Store and GitHub installs have
different signatures and cannot upgrade over each other; that has always
been true.

**Dry-run:** `gh workflow run release.yml --ref main -f dry_run=true` builds,
signs, verifies, and uploads APK+SBOM as a `release-dry-run` artifact without
publishing or attesting. Dispatch is deliberately restricted to `main`.

**Key-leak runbook (CI release key):** the blast radius is "someone can
sign an APK whose signature matches GitHub releases" — provenance
verification is unaffected and still distinguishes real releases. To
rotate: (1) generate a fresh keystore (`keytool -genkeypair`, see PR 2 of
#252 for the exact recipe), (2) replace the four `RELEASE_*` GitHub
secrets and the `EXPECTED_CERT_SHA256` pin in `release.yml`, (3) note in
the next release that sideloaders must uninstall/reinstall once. No Play
Console involvement.

> **Status: postponed follow-up of #252** — arrives with the auto-regen
> workflow; remove this note when that lands.

**Token runbook (planned `DEPENDABOT_REGEN_TOKEN`):** needed only once the
postponed auto-regen workflow lands — fine-grained PAT, this repo only,
Contents read/write, 90-day expiry, stored as a **Dependabot** secret
(`gh secret set DEPENDABOT_REGEN_TOKEN --app dependabot`). On expiry,
Dependabot PRs fail regen with an auth error at checkout/push; renew with
a fresh PAT via the same command.

**"Am I affected?" (new CVE in some library):** download `bom.json` from
the latest release (or run `./gradlew :app:cyclonedxBom` locally) and
search it for the artifact — answer in minutes, no build required.

## Dependency checksum verification (layer 1)

`gradle/verification-metadata.xml` records the sha256 of every resolved
artifact (dependencies *and* plugins). Any mismatch — tampered artifact,
typosquat, poisoned mirror — fails the build before code runs.

**What it does and does not guarantee:** for artifacts already in the
tree, any byte change is fatal. For a *newly bumped* version (Dependabot),
the regenerated checksum is trust-on-first-use — it pins whatever the
regen run downloaded. Verification protects all unchanged artifacts and
every subsequent fetch of the new one; the authenticity of the new version
itself rests on advisory data and review of the bump PR. The **initial
baseline is itself one TOFU event**: it attests continuity from the
July 2026 generation environment, not upstream authenticity —
`verify-signatures=false` is the deliberate scope boundary.

After **any** dependency change, regenerate:

    export JAVA_HOME=/path/to/jdk-21  # must be JDK 21
    ./gradlew --write-verification-metadata sha256 --refresh-dependencies \
      assembleDebug assembleRelease testDebugUnitTest lintDebug detekt \
      assembleDebugAndroidTest :app:cyclonedxBom

`--refresh-dependencies` is not optional: a warm local cache skips
re-recording parent POMs and module metadata, producing a file that passes
locally and fails CI's cold resolution (this bit PR 3 itself). Triage rule:
missing `.pom`/`.module` entries for versions nothing pins are
candidate-metadata drift — fix by regenerating, **never** by weakening
`<configuration>`.

and commit the updated file. **Dependabot bumps currently require this
manually** — and the bumped tree is unreviewed code, so do NOT run the
full command on a bot branch directly: it executes the new dependency,
plugin, and test code on your machine. Instead, on bot branches run the
`--dry-run` form first (it resolves without executing tasks and writes
`gradle/verification-metadata.dryrun.xml`), review the bump and the
dryrun diff against advisory data, and only then run the full command
(or adopt the dryrun file and let CI's cold-cache run prove
completeness). Note that even `--dry-run` executes configuration-time
plugin code — for a suspicious bump, regenerate in a disposable
container. The monthly grouped Gradle PR arrives red until regen. An
auto-regen workflow (hardened design in the #252 plan: `--dry-run`
resolution on an ephemeral runner, PAT confined to the push step) is a
**postponed follow-up**, waiting on its fine-grained PAT being
provisioned. A red build complaining about "Dependency verification
failed" on a *non*-Dependabot branch means you changed dependencies
without regenerating (or something genuinely tampered — check which
artifact and why before regenerating).

When re-testing verification locally, pass `--no-configuration-cache`:
configuration-cache reuse skips resolution entirely and can silently
bypass verification, making a tampered file look green.

The `dependency-submission` CI job runs with verification off by design:
it only reports the graph, and its init-script-injected plugin is not in
the metadata. **Rollback coupling:** reverting PR 2 (CycloneDX) also
requires dropping `:app:cyclonedxBom` from the command above (and from
the auto-regen workflow once that postponed follow-up lands) — the task
only exists while the plugin is applied.

## Outbound-leak guard (layer 6)

Supply chain hardening usually means controlling what you *pull in*; this
layer controls what you *push out* of the machine into a public repo.
gitleaks scans diff **content**; it will not flag a committed state
directory (AI-tooling vector DB, session journal, cache) or a binary
keystore containing no classic secret pattern.

`.github/tracked-path-denylist.txt` is the source of truth: one git glob
per line; the `tracked-path-denylist` CI job fails if any **tracked** file
matches. Mirror every addition into `.gitignore` (prevention) — the CI job
is detection for when prevention fails. `.claude/commands/` is
deliberately tracked (public pipeline skills); only `.claude`'s local
state (`settings.local.json`) is denylisted.

To fix a violation: `git rm --cached <path>`, confirm `.gitignore` covers
it, and if the content was sensitive treat it as leaked (it was pushed) —
rotate/purge accordingly. This guard is **point-in-time**: a file that
ever reached a pushed commit is leaked even if since deleted — the guard
prevents recurrence; it does not audit history.

## Intel signing (layer 7)

Release-signing (layer 4) covers the APK. Detection content does not ship
in the APK alone: the app pulls rules and `ioc-data` from
`android-sigma-rules/rules` main every 12 hours. Since 1.0.0 (#238) that
content is trusted only through a signed release index. Code:
`app/src/main/java/com/androdr/integrity/`; design:
`docs/superpowers/specs/2026-12-02-signed-intel-releases-design.md`;
behaviour in detail: `docs/ARCHITECTURE.md` ("Signed intel releases").

**What is signed.** `release.json` (format 1) holds a monotonic `version`
and the SHA-256 of the two manifests, `rules.sha256` and `ioc-data.sha256`.
Each manifest lists the SHA-256 of every delivered file, so every per-file
check hangs off the one signature. For the default repo the rule list is
the keys of the signed `rules.sha256`; the unsigned `rules.txt` is not
read, so it cannot drop a rule. The signature, `release.json.sig`, is an
OpenSSH `SSHSIG` over `release.json` in namespace `androdr-intel-release`,
made offline with `scripts/sign-release.py` in the rules repo (the rules
README describes publishing).

**Trust root.** Two owner FIDO2 `sk-ssh-ed25519@openssh.com` keys, a
primary and a backup, whose public keys are compiled into the app
(`ReleaseKeys.kt`). A signature from any other key is refused, as is one
whose authenticator flags lack user presence (touch) or user verification
(fingerprint or PIN). The rules repo's CI re-verifies signatures against
`validation/allowed_signers`; that catches mistakes, not a hostile PR —
the keys built into the app are the security boundary.

**Key rotation and backup.** Losing the primary means signing with the
backup, which every install already trusts, so publishing continues
without an app release. Adding a key needs an app release first: ship an
app that trusts the new key alongside one still held, keep signing with a
key both old and new apps trust until the fleet has updated, and only then
add the new key to the rules repo's `validation/allowed_signers` (and,
later, drop the retired key from the app). If both keys are lost, no
release can be signed that existing installs accept; they keep their last
verified content, and updates resume only for installs that take an app
release with new keys. The full runbook is in the rules repo README.

**Rollback.** The app refuses a `release.json` whose `version` is below
`max(persisted floor, BuildConfig.MIN_RELEASE_VERSION)`. The persisted
floor rises only after both manifests matched the same release. Release
builds bake `MIN_RELEASE_VERSION` from the pinned submodule's
`release.json`, so the pin must be on rules main: the `verifyRulesPinOnMain`
Gradle task (a dependency of `assembleRelease` / `bundleRelease`, no
bypass) and a matching step in `release.yml` refuse a pin that is not.
Debug builds are not gated.

**Failure behaviour.** Fail closed. A bad, unknown-key or wrong-namespace
signature, a rollback, a manifest that differs from the signed index, or a
listed file that is missing or does not match means the content that
refusal covers is not used (files that did verify still load); bundled
content stays, and the engine keeps
its last verified default-repo rules. Each refusal is recorded per feed in
`feed_health` (`signature_invalid`, `rollback_refused`,
`release_unreachable`, `release_mismatch`). The `device_auditor` rule
**androdr-114** (medium) raises a finding when an integrity failure has
been re-observed for 1 hour or any failure of a critical feed for 36 hours
(three missed 12-hour cycles). Custom rule URLs from settings are outside
this scheme: they load unsigned, may not be the default repo, and may not
replace a bundled or default-repo rule id.

## Enforcement summary

- Ruleset "Protect main": PRs required, required check `ci-success` (which
  folds in dependency-review, the denylist guard, and all build gates), no
  force-push/deletion.
- **CodeQL is advisory, not merge-blocking** (empirically settled
  2026-07-16): GitHub's `code_scanning` ruleset rule blocks any PR whose
  changed paths don't trigger the path-filtered CodeQL workflow — it does
  not treat "analysis not expected" as satisfied — so a docs-only PR
  wedges permanently. The rule was added, probed, and rolled back per the
  recorded plan. CodeQL findings still land in the Security tab and as PR
  annotations on code PRs; revisit if GitHub adds path-aware expectation
  handling (or if we ever accept always-running CodeQL on every PR).
- Classic branch protection on `main` also requires `ci-success`, with
  **strict** status checks (the branch must be up to date with `main`) and
  **`enforce_admins` enabled**, so an admin cannot merge past red CI. The
  ruleset's own admin bypass (`bypass_mode: always`) remains but does not
  lift the branch-protection requirement.
- **Known limits:** an admin can still change or remove these settings —
  the gates constrain automation and habit, not a determined or deceived
  admin, and "turn off protection to merge this" remains a
  social-engineering channel. The ruleset's own required check is
  non-strict; strictness comes from branch protection.
- **Unwind order (historical note):** if a `code_scanning` ruleset rule is
  ever re-added, disabling CodeQL requires deleting that rule *first*, or
  merges wedge waiting for analyses that never arrive — the same wedge the
  2026-07-16 probe hit from the path-filter side.
- `release.yml` refuses to publish unless `ci-success` passed for the SHA
  and the APK signature matches the pinned certificate digest.
