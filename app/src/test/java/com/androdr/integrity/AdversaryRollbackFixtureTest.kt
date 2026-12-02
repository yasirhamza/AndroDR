package com.androdr.integrity

import com.androdr.BuildConfig
import com.androdr.ioc.RemoteText
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The adversary harness's rollback scenario (`intel_release_rollback`, #238) serves the rules
 * repo's first signed release (commit ed930cc), committed under
 * `test-adversary/fixtures/intel/rollback/`. It proves rollback protection only while that
 * release is (a) validly signed by a baked-in key, with the touch and PIN flags, and (b) below
 * the build floor; otherwise the device would refuse it for another reason and the scenario
 * would test the wrong thing. Both facts, and the verifier's verdict, are pinned here.
 */
class AdversaryRollbackFixtureTest {
    private val dir = listOf(
        File("../test-adversary/fixtures/intel/rollback"),
        File("test-adversary/fixtures/intel/rollback"),
    ).first { File(it, "release.json").isFile }
    private val release = File(dir, "release.json").readBytes()
    private val sig = File(dir, "release.json.sig").readText()

    @Test fun `fixture is a genuine signed release`() {
        assertEquals(SshSig.Result.Valid, SshSig.verify(sig, release, "androdr-intel-release", ReleaseKeys.blobs()))
    }

    @Test fun `fixture version is below the build floor`() {
        val index = requireNotNull(ReleaseIndex.parse(release)) { "fixture release.json does not parse" }
        assertEquals(1796223551L, index.version)
        assertTrue("fixture must stay below MIN_RELEASE_VERSION", index.version < BuildConfig.MIN_RELEASE_VERSION)
    }

    @Test fun `the verifier refuses it as a rollback`() = runBlocking {
        val files = mapOf("release.json" to String(release, Charsets.UTF_8), "release.json.sig" to sig)
        val remote = RemoteText { url -> files[url.substringAfterLast('/')] }
        val floor = object : ReleaseFloorStore {
            override suspend fun get() = 0L
            override suspend fun raiseTo(version: Long) = Unit
        }
        val outcome = SignedReleaseVerifier(remote, floor, ReleaseKeys.blobs(), BuildConfig.MIN_RELEASE_VERSION) { 0L }
            .current()
        assertEquals(ReleaseOutcome.Refused(IntegrityReason.ROLLBACK_REFUSED), outcome)
    }
}
