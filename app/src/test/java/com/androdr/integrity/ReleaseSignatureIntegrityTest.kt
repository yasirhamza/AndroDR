package com.androdr.integrity

import com.androdr.BuildConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.util.Base64

/**
 * Build-time guard that the pinned android-sigma-rules submodule's signed release still
 * matches the app. Sibling of `RuleManifestIntegrityTest`. The device fails closed on any
 * of these drifting (release rejected, all remote intel dropped), with no build-time signal:
 *  - `release.json` must verify against the baked-in [ReleaseKeys];
 *  - its manifest hashes must match the pinned `rules.sha256` / `ioc-data.sha256`, hashed
 *    the way the device does (UTF-8 text via [ManifestVerifier.sha256]);
 *  - `validation/allowed_signers` (what the rules repo's CI verifies against) must list
 *    exactly the keys baked into the app;
 *  - `BuildConfig.MIN_RELEASE_VERSION` must equal the pinned release version.
 *
 * The logic is the pure [checkReleaseConsistency]; the negative tests feed it tampered
 * copies of the pinned files to prove each check can fail.
 */
class ReleaseSignatureIntegrityTest {

    private class Pinned(root: File) {
        val release = File(root, "release.json").readBytes()
        val sig = File(root, "release.json.sig").readText()
        val rules = File(root, "rules.sha256").readText(Charsets.UTF_8)
        val ioc = File(root, "ioc-data.sha256").readText(Charsets.UTF_8)
        val allowedSigners = File(root, "validation/allowed_signers").readText(Charsets.UTF_8)

        fun problems(
            release: ByteArray = this.release,
            rules: String = this.rules,
            allowedSigners: String = this.allowedSigners,
        ) = checkReleaseConsistency(release, sig, rules, ioc, allowedSigners)
    }

    private fun repoRoot(): File? = listOf(
        File("third-party/android-sigma-rules"),
        File("../third-party/android-sigma-rules"),
    ).firstOrNull { File(it, "release.json").isFile }

    /** Pinned submodule files, or skip locally when absent. Under CI (env `CI` set) absence is a failure. */
    private fun pinned(): Pinned {
        val root = repoRoot()
        val needed = listOf(
            "release.json", "release.json.sig", "rules.sha256", "ioc-data.sha256", "validation/allowed_signers",
        )
        val complete = root != null && needed.all { File(root, it).isFile }
        if (!complete && System.getenv("CI") != null) {
            fail("android-sigma-rules submodule (with its signed release) is missing in CI - checked nothing")
        }
        assumeTrue("android-sigma-rules submodule not checked out - skipping", complete)
        return Pinned(requireNotNull(root))
    }

    // Committed fixtures: a real owner-signed release, so the negative gates never skip.
    private val fixtureDir = File("src/test/resources/release-sig")
    private val fixtureRelease get() = File(fixtureDir, "yubikey-release.json").readBytes()
    private val fixtureSig get() = File(fixtureDir, "yubikey-release.json.sig").readText()
    private val fixtureKeyBlob get() = File(fixtureDir, "yubikey-primary.pub").readText().trim().split(' ')[1]
    private val fixtureBackupKeyBlob get() = File(fixtureDir, "yubikey-backup.pub").readText().trim().split(' ')[1]
    private val fixtureBackupRelease get() = File(fixtureDir, "yubikey-backup-release.json").readBytes()
    private val fixtureBackupSig get() = File(fixtureDir, "yubikey-backup-release.json.sig").readText()
    private val fixtureRulesManifest = "fixture rules manifest\n"
    private val fixtureIocManifest = "fixture ioc manifest\n"

    private fun signers(vararg blobs: String) = blobs.joinToString("") {
        "$PRINCIPAL namespaces=\"$NAMESPACE\" sk-ssh-ed25519@openssh.com $it comment\n"
    }

    private fun bakedSigners() =
        signers(*ReleaseKeys.blobs().map { Base64.getEncoder().encodeToString(it) }.toTypedArray())

    private fun fixtureIndex() = ReleaseIndex(
        1L,
        mapOf(
            "rules.sha256" to ManifestVerifier.sha256(fixtureRulesManifest),
            "ioc-data.sha256" to ManifestVerifier.sha256(fixtureIocManifest),
        ),
    )

    private fun assertNoProblems(prefix: String, problems: List<String>) {
        val mine = problems.filter { it.startsWith(prefix) }
        if (mine.isNotEmpty()) fail(mine.joinToString("\n"))
    }

    @Test
    fun `pinned release json verifies with baked keys`() {
        val p = pinned()
        assertNoProblems("SIGNATURE", p.problems())
    }

    /**
     * SshSig.verify refuses a signature lacking the user-present or user-verified flag
     * (reasons flags_missing_up / flags_missing_uv), so a Valid result proves both are
     * set. This test names that guarantee separately so the failure message is explicit.
     */
    @Test
    fun `pinned release signature has UP and UV flags`() {
        val p = pinned()
        val result = SshSig.verify(p.sig, p.release, NAMESPACE, ReleaseKeys.blobs())
        if (result is SshSig.Result.Invalid && result.why.startsWith("flags_missing")) {
            fail("pinned release.json.sig was not made with touch+PIN (UP and UV): ${result.why}")
        }
        assertEquals(SshSig.Result.Valid, result)
    }

    /**
     * G4 end-to-end (#238 final review, H): a real release signed with the BACKUP key
     * (YubiKey 5Ci, PIN) verifies with the keys baked into the app, proving that losing the
     * primary key needs no app release. The proof is the v1.0 release (rules `0f71fd2`, version
     * 1796316347), kept as a committed fixture so it holds for every later build. It used to be
     * pinned-release-only, which wrongly forced every later release onto the backup key; routine
     * releases are signed with the primary key, and `pinned release json verifies with baked keys`
     * accepts either.
     */
    @Test
    fun `backup-signed v1_0 release verifies with the backup key and the baked keys`() {
        val backup = Base64.getDecoder().decode(fixtureBackupKeyBlob)
        val primary = Base64.getDecoder().decode(fixtureKeyBlob)
        assertEquals(
            "v1.0 fixture is not a valid signature by the backup key",
            SshSig.Result.Valid,
            SshSig.verify(fixtureBackupSig, fixtureBackupRelease, NAMESPACE, listOf(backup)),
        )
        assertTrue(
            "v1.0 fixture must not verify with the primary key alone (else it proves nothing about the backup)",
            SshSig.verify(fixtureBackupSig, fixtureBackupRelease, NAMESPACE, listOf(primary)) != SshSig.Result.Valid,
        )
        assertEquals(
            "the app's baked keys reject a backup-signed release",
            SshSig.Result.Valid,
            SshSig.verify(fixtureBackupSig, fixtureBackupRelease, NAMESPACE, ReleaseKeys.blobs()),
        )
    }

    @Test
    fun `backup key fixture is the backup key baked into the app`() {
        assertEquals(fixtureBackupKeyBlob, ReleaseKeys.BACKUP.split(' ')[1])
    }

    @Test
    fun `pinned release hashes match pinned manifests`() {
        val p = pinned()
        assertNoProblems("HASH", p.problems())
    }

    @Test
    fun `allowed_signers equals ReleaseKeys`() {
        val p = pinned()
        assertNoProblems("SIGNERS", p.problems())
    }

    @Test
    fun `BuildConfig MIN_RELEASE_VERSION equals pinned release version`() {
        val p = pinned()
        val index = requireNotNull(ReleaseIndex.parse(p.release)) { "pinned release.json does not parse" }
        assertEquals(index.version, BuildConfig.MIN_RELEASE_VERSION)
    }

    @Test
    fun `fixture release verifies and consistent in-test manifests and signers pass`() {
        assertEquals(emptyList<String>(), checkSignature(fixtureRelease, fixtureSig))
        assertEquals(
            emptyList<String>(),
            checkHashes(fixtureIndex(), fixtureRulesManifest, fixtureIocManifest),
        )
        assertEquals(emptyList<String>(), checkSigners(bakedSigners()))
    }

    @Test
    fun `a one-byte-altered rules manifest is flagged`() {
        val altered = fixtureRulesManifest.replaceFirst('f', 'g')
        val problems = checkHashes(fixtureIndex(), altered, fixtureIocManifest)
        assertTrue(problems.any { it.startsWith("HASH") && it.contains("rules.sha256") })
    }

    @Test
    fun `a tampered release json is flagged`() {
        val tampered = fixtureRelease.copyOf().also { it[it.size - 3] = (it[it.size - 3] + 1).toByte() }
        assertTrue(checkSignature(tampered, fixtureSig).any { it.startsWith("SIGNATURE") })
    }

    @Test
    fun `a swapped key in allowed_signers is flagged`() {
        val primary = Base64.getEncoder().encodeToString(ReleaseKeys.blobs()[0])
        assertTrue(checkSigners(signers(primary, primary)).any { it.startsWith("SIGNERS") })
        assertTrue(checkSigners(signers(primary)).any { it.startsWith("SIGNERS") })
        assertEquals(primary, fixtureKeyBlob)
    }

    @Test
    fun `an allowed_signers line with wrong principal or namespace is flagged`() {
        val badPrincipal = bakedSigners().replace("$PRINCIPAL ", "someone-else ")
        assertTrue(checkSigners(badPrincipal).any { it.startsWith("SIGNERS") })
        val badNamespace = bakedSigners().replace(NAMESPACE, "git")
        assertTrue(checkSigners(badNamespace).any { it.startsWith("SIGNERS") })
    }

    companion object {
        const val NAMESPACE = "androdr-intel-release"
        const val PRINCIPAL = "androdr-release"
        private const val FIELDS_PER_LINE = 5 // principal options keytype blob comment

        /**
         * Pure core: every way the pinned release can disagree with the app, as lines
         * prefixed SIGNATURE / HASH / SIGNERS. Empty means consistent.
         */
        fun checkReleaseConsistency(
            releaseBytes: ByteArray,
            sigArmored: String,
            rulesManifest: String,
            iocManifest: String,
            allowedSigners: String,
        ): List<String> {
            val index = ReleaseIndex.parse(releaseBytes)
            val hashProblems = if (index == null) {
                listOf("HASH: release.json does not parse as a format-1 release index")
            } else {
                checkHashes(index, rulesManifest, iocManifest)
            }
            return checkSignature(releaseBytes, sigArmored) + hashProblems + checkSigners(allowedSigners)
        }

        fun checkSignature(releaseBytes: ByteArray, sigArmored: String): List<String> {
            val sig = SshSig.verify(sigArmored, releaseBytes, NAMESPACE, ReleaseKeys.blobs())
            return if (sig is SshSig.Result.Invalid) {
                listOf("SIGNATURE: release.json does not verify (${sig.why})")
            } else {
                emptyList()
            }
        }

        fun checkHashes(index: ReleaseIndex, rulesManifest: String, iocManifest: String): List<String> =
            mapOf("rules.sha256" to rulesManifest, "ioc-data.sha256" to iocManifest).mapNotNull { (name, text) ->
                val actual = ManifestVerifier.sha256(text)
                if (index.manifestHashes[name] != actual) {
                    "HASH: $name signed=${index.manifestHashes[name]} actual=$actual"
                } else {
                    null
                }
            }

        fun checkSigners(allowedSigners: String): List<String> {
            val problems = mutableListOf<String>()
            val lines = allowedSigners.lines().filter { it.isNotBlank() }
            if (!lines.all { it.split(' ').size == FIELDS_PER_LINE }) {
                return listOf("SIGNERS: allowed_signers line is not '<principal> <options> <keytype> <key> <comment>'")
            }
            for (line in lines) {
                val f = line.split(' ')
                if (f[0] != PRINCIPAL) problems += "SIGNERS: principal '${f[0]}' != '$PRINCIPAL'"
                val wantOptions = "namespaces=\"$NAMESPACE\""
                if (f[1] != wantOptions) problems += "SIGNERS: options '${f[1]}' != $wantOptions"
            }
            val listed = lines.map { Base64.getDecoder().decode(it.split(' ')[3]).toList() }.toSet()
            val baked = ReleaseKeys.blobs().map { it.toList() }.toSet()
            if (listed != baked) problems += "SIGNERS: allowed_signers keys differ from ReleaseKeys"
            return problems
        }
    }
}
