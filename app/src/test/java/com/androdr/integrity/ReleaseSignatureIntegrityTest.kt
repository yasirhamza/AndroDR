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
        File("/home/yasir/AndroDR/third-party/android-sigma-rules"),
    ).firstOrNull { it.isDirectory }

    private fun pinned(): Pinned {
        val root = repoRoot()
        assumeTrue("android-sigma-rules submodule not checked out - skipping", root != null)
        requireNotNull(root)
        val needed = listOf(
            "release.json", "release.json.sig", "rules.sha256", "ioc-data.sha256", "validation/allowed_signers",
        )
        assumeTrue("pinned release files missing - skipping", needed.all { File(root, it).isFile })
        return Pinned(root)
    }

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
    fun `a one-byte-altered rules manifest is flagged`() {
        val p = pinned()
        val altered = p.rules.replaceFirst(p.rules[0], if (p.rules[0] == 'a') 'b' else 'a')
        assertTrue(p.problems(rules = altered).any { it.startsWith("HASH") && it.contains("rules.sha256") })
    }

    @Test
    fun `a tampered release json is flagged`() {
        val p = pinned()
        val tampered = p.release.copyOf().also { it[it.size - 3] = (it[it.size - 3] + 1).toByte() }
        assertTrue(p.problems(release = tampered).any { it.startsWith("SIGNATURE") })
    }

    @Test
    fun `a swapped key in allowed_signers is flagged`() {
        val p = pinned()
        val lines = p.allowedSigners.lines().filter { it.isNotBlank() }
        val primaryBlob = lines[0].split(' ')[3]
        val swapped = lines[1].split(' ').toMutableList().also { it[3] = primaryBlob }.joinToString(" ")
        assertTrue(p.problems(allowedSigners = lines[0] + "\n" + swapped + "\n").any { it.startsWith("SIGNERS") })
    }

    @Test
    fun `an allowed_signers line with wrong principal or namespace is flagged`() {
        val p = pinned()
        val badPrincipal = p.allowedSigners.replace("androdr-release ", "someone-else ")
        assertTrue(p.problems(allowedSigners = badPrincipal).any { it.startsWith("SIGNERS") })
        val badNamespace = p.allowedSigners.replace("androdr-intel-release", "git")
        assertTrue(p.problems(allowedSigners = badNamespace).any { it.startsWith("SIGNERS") })
    }

    companion object {
        private const val NAMESPACE = "androdr-intel-release"
        private const val PRINCIPAL = "androdr-release"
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
            val problems = mutableListOf<String>()

            val sig = SshSig.verify(sigArmored, releaseBytes, NAMESPACE, ReleaseKeys.blobs())
            if (sig is SshSig.Result.Invalid) problems += "SIGNATURE: release.json does not verify (${sig.why})"

            val index = ReleaseIndex.parse(releaseBytes)
            if (index == null) {
                problems += "HASH: release.json does not parse as a format-1 release index"
            } else {
                mapOf("rules.sha256" to rulesManifest, "ioc-data.sha256" to iocManifest).forEach { (name, text) ->
                    val actual = ManifestVerifier.sha256(text)
                    if (index.manifestHashes[name] != actual) {
                        problems += "HASH: $name signed=${index.manifestHashes[name]} actual=$actual"
                    }
                }
            }

            val lines = allowedSigners.lines().filter { it.isNotBlank() }
            val fieldsOk = lines.all { it.split(' ').size == FIELDS_PER_LINE }
            if (!fieldsOk) {
                problems += "SIGNERS: allowed_signers line is not '<principal> <options> <keytype> <key> <comment>'"
            } else {
                for (line in lines) {
                    val f = line.split(' ')
                    if (f[0] != PRINCIPAL) problems += "SIGNERS: principal '${f[0]}' != '$PRINCIPAL'"
                    val wantOptions = "namespaces=\"$NAMESPACE\""
                    if (f[1] != wantOptions) problems += "SIGNERS: options '${f[1]}' != $wantOptions"
                }
                val listed = lines.map { Base64.getDecoder().decode(it.split(' ')[3]).toList() }.toSet()
                val baked = ReleaseKeys.blobs().map { it.toList() }.toSet()
                if (listed != baked) problems += "SIGNERS: allowed_signers keys differ from ReleaseKeys"
            }
            return problems
        }
    }
}
