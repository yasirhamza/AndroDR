package com.androdr.ioc

import com.androdr.integrity.FakeReleaseGate
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.ManifestVerifier
import com.androdr.integrity.ReleaseCheck
import com.androdr.integrity.ReleaseIndex
import com.androdr.integrity.ReleaseOutcome
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Test helpers: a network stub plus a matching `ioc-data.sha256`. */
class FakeRemote(
    files: Map<String, String>,
    manifestBody: String? = manifestFor(files),
) : RemoteText {
    private val bodies = HashMap<String, String>()
    val calls = ArrayList<String>()

    init {
        files.forEach { (path, body) -> bodies["$RULES_REPO_BASE_URL$path"] = body }
        manifestBody?.let { bodies["${RULES_REPO_BASE_URL}ioc-data.sha256"] = it }
    }

    fun set(path: String, body: String) { bodies["$RULES_REPO_BASE_URL$path"] = body }
    fun remove(path: String) { bodies.remove("$RULES_REPO_BASE_URL$path") }
    fun setManifest(body: String?) {
        if (body == null) bodies.remove("${RULES_REPO_BASE_URL}ioc-data.sha256")
        else bodies["${RULES_REPO_BASE_URL}ioc-data.sha256"] = body
    }

    override suspend fun get(url: String): String? { calls += url; return bodies[url] }

    companion object {
        fun manifestFor(files: Map<String, String>): String =
            files.entries.joinToString("\n") { "${ManifestVerifier.sha256(it.value)}  ${it.key}" }
    }
}

class IocDataManifestTest {

    private val path = "ioc-data/c2-domains.yml"

    @Test
    fun `matching hash returns content`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        assertEquals("a: 1", IocDataManifest(remote, FakeReleaseGate()).verified(path))
    }

    @Test
    fun `hash mismatch returns null`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        remote.set(path, "a: 2")
        assertNull(IocDataManifest(remote, FakeReleaseGate()).verified(path))
    }

    @Test
    fun `file absent from manifest returns null`() = runBlocking {
        val remote = FakeRemote(mapOf("ioc-data/other.yml" to "x"))
        remote.set(path, "a: 1")
        assertNull(IocDataManifest(remote, FakeReleaseGate()).verified(path))
    }

    @Test
    fun `missing manifest returns null`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"), manifestBody = null)
        assertNull(IocDataManifest(remote, FakeReleaseGate()).verified(path))
    }

    @Test
    fun `empty or corrupt manifest returns null`() = runBlocking {
        val empty = FakeRemote(mapOf(path to "a: 1"), manifestBody = "")
        assertNull(IocDataManifest(empty, FakeReleaseGate()).verified(path))
        val garbage = FakeRemote(mapOf(path to "a: 1"), manifestBody = "garbage no sep")
        assertNull(IocDataManifest(garbage, FakeReleaseGate()).verified(path))
    }

    @Test
    fun `failed manifest fetch is not cached`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"), manifestBody = null)
        val manifest = IocDataManifest(remote, FakeReleaseGate())
        assertNull(manifest.verified(path))
        remote.setManifest(FakeRemote.manifestFor(mapOf(path to "a: 1")))
        assertEquals("a: 1", manifest.verified(path))
        assertEquals(2, remote.calls.count { it.endsWith("ioc-data.sha256") })
    }

    @Test
    fun `good manifest is cached for ten minutes then refetched`() = runBlocking {
        var now = 0L
        val remote = FakeRemote(mapOf(path to "a: 1"))
        val manifest = IocDataManifest(remote, FakeReleaseGate()) { now }
        manifest.verified(path)
        now = 9 * 60_000L
        manifest.verified(path)
        assertEquals(1, remote.calls.count { it.endsWith("ioc-data.sha256") })
        now = 11 * 60_000L
        manifest.verified(path)
        assertEquals(2, remote.calls.count { it.endsWith("ioc-data.sha256") })
    }

    @Test
    fun `oversize content returns null`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "0123456789"))
        assertNull(IocDataManifest(remote, FakeReleaseGate()).verified(path, maxChars = 5))
    }

    // Final review item 8: a cancelled fetch must cancel, not read as "unusable manifest".

    @Test(expected = kotlinx.coroutines.CancellationException::class)
    fun `cancellation during the manifest fetch is rethrown`(): Unit = runBlocking {
        val remote = RemoteText { throw kotlinx.coroutines.CancellationException("stop") }
        IocDataManifest(remote, FakeReleaseGate()).verified(path)
        Unit
    }

    @Test(expected = kotlinx.coroutines.CancellationException::class)
    fun `cancellation during the file fetch is rethrown`(): Unit = runBlocking {
        val good = FakeRemote(mapOf(path to "a: 1"))
        val remote = RemoteText { url ->
            if (url.endsWith("ioc-data.sha256")) good.get(url)
            else throw kotlinx.coroutines.CancellationException("stop")
        }
        IocDataManifest(remote, FakeReleaseGate()).verified(path)
        Unit
    }

    // Signed release gate (#238)

    @Test
    fun `refused release yields empty hashes and verified returns null`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        val m = IocDataManifest(remote, FakeReleaseGate.refusing(IntegrityReason.ROLLBACK_REFUSED))
        assertNull(m.verified(path))
        assertEquals(ReleaseCheck(IntegrityReason.ROLLBACK_REFUSED, null), m.releaseCheck())
        assertEquals(0, remote.calls.size)
    }

    @Test
    fun `ioc-data sha256 mismatch sets release_mismatch`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        val index = FakeReleaseGate.indexFor("x", "not the served manifest")
        val m = IocDataManifest(remote, FakeReleaseGate(ReleaseOutcome.Verified(index), strict = true))
        assertNull(m.verified(path))
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), m.releaseCheck())
    }

    @Test
    fun `matching release verifies files as before`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        val index = FakeReleaseGate.indexFor("x", FakeRemote.manifestFor(mapOf(path to "a: 1")))
        val m = IocDataManifest(remote, FakeReleaseGate(ReleaseOutcome.Verified(index), strict = true))
        assertEquals("a: 1", m.verified(path))
        assertEquals(ReleaseCheck(null, index), m.releaseCheck())
    }

    @Test
    fun `cached manifest is not reused under a different release index or a refusal`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        val gate = FakeReleaseGate()
        val m = IocDataManifest(remote, gate)
        assertEquals("a: 1", m.verified(path))
        assertEquals("a: 1", m.verified(path))
        assertEquals(1, remote.calls.count { it.endsWith("ioc-data.sha256") })
        gate.outcome = ReleaseOutcome.Verified(ReleaseIndex(2, FakeReleaseGate.DEFAULT_INDEX.manifestHashes))
        assertEquals("a: 1", m.verified(path))
        assertEquals(2, remote.calls.count { it.endsWith("ioc-data.sha256") })
        gate.outcome = ReleaseOutcome.Refused(IntegrityReason.RELEASE_UNREACHABLE)
        assertNull(m.verified(path))
        assertEquals(IntegrityReason.RELEASE_UNREACHABLE, m.releaseCheck().reason)
        // A refusal invalidates the cache: the same index verified again must refetch the manifest.
        gate.outcome = ReleaseOutcome.Verified(ReleaseIndex(2, FakeReleaseGate.DEFAULT_INDEX.manifestHashes))
        assertEquals("a: 1", m.verified(path))
        assertEquals(3, remote.calls.count { it.endsWith("ioc-data.sha256") })
    }

    @Test
    fun `manifest body null under a verified release is release_unreachable`() = runBlocking {
        val m = IocDataManifest(FakeRemote(mapOf(path to "a: 1"), manifestBody = null), FakeReleaseGate())
        assertNull(m.verified(path))
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null), m.releaseCheck())
    }

    @Test
    fun `empty manifest matching the signed hash is release_mismatch`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"), manifestBody = "")
        val gate = FakeReleaseGate(ReleaseOutcome.Verified(FakeReleaseGate.indexFor("x", "")), strict = true)
        val m = IocDataManifest(remote, gate)
        assertNull(m.verified(path))
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), m.releaseCheck())
    }

    @Test
    fun `releaseCheck returns the evaluation it ran`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        val index = FakeReleaseGate.indexFor("x", FakeRemote.manifestFor(mapOf(path to "a: 1")))
        val gate = FakeReleaseGate(ReleaseOutcome.Verified(index), strict = true)
        val m = IocDataManifest(remote, gate)
        assertEquals(ReleaseCheck(null, index), m.releaseCheck())

        gate.outcome = ReleaseOutcome.Refused(IntegrityReason.SIGNATURE_INVALID)
        assertEquals(ReleaseCheck(IntegrityReason.SIGNATURE_INVALID, null), m.releaseCheck())

        remote.setManifest("tampered")
        gate.outcome = ReleaseOutcome.Verified(index)
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), m.releaseCheck())
    }

    @Test
    fun `releaseCheck reuses the cached manifest of the same release`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        val m = IocDataManifest(remote, FakeReleaseGate())
        assertEquals("a: 1", m.verified(path))
        assertEquals(ReleaseCheck(null, FakeReleaseGate.DEFAULT_INDEX), m.releaseCheck())
        assertEquals(1, remote.calls.count { it.endsWith("ioc-data.sha256") })
    }

    // A listed file whose body never arrives is release_unreachable; one that arrives bad is release_mismatch (#238)

    @Test
    fun `a listed file that cannot be fetched makes releaseCheck release_unreachable until the next refresh`() =
        runBlocking {
            val remote = FakeRemote(mapOf(path to "a: 1"))
            remote.remove(path)
            val m = IocDataManifest(remote, FakeReleaseGate())
            m.resetFileFailures()
            assertNull(m.verified(path))
            assertEquals(ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null), m.releaseCheck())

            m.resetFileFailures()
            assertEquals(ReleaseCheck(null, FakeReleaseGate.DEFAULT_INDEX), m.releaseCheck())
        }

    @Test
    fun `a listed file whose hash does not match makes releaseCheck release_mismatch`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        remote.set(path, "a: 2")
        val m = IocDataManifest(remote, FakeReleaseGate())
        m.resetFileFailures()
        assertNull(m.verified(path))
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), m.releaseCheck())
    }

    @Test
    fun `a file the manifest does not list is not a release failure`() = runBlocking {
        val remote = FakeRemote(mapOf("ioc-data/other.yml" to "x"))
        val m = IocDataManifest(remote, FakeReleaseGate())
        m.resetFileFailures()
        assertNull(m.verified(path))
        assertEquals(ReleaseCheck(null, FakeReleaseGate.DEFAULT_INDEX), m.releaseCheck())
    }

    @Test
    fun `a refused release still reports its own reason, not release_mismatch`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        remote.set(path, "a: 2")
        val gate = FakeReleaseGate()
        val m = IocDataManifest(remote, gate)
        m.resetFileFailures()
        assertNull(m.verified(path))
        gate.outcome = ReleaseOutcome.Refused(IntegrityReason.SIGNATURE_INVALID)
        assertEquals(ReleaseCheck(IntegrityReason.SIGNATURE_INVALID, null), m.releaseCheck())
    }

    @Test
    fun `an oversized body for a listed file makes releaseCheck release_mismatch`() = runBlocking {
        val remote = FakeRemote(mapOf(path to "a: 1"))
        val m = IocDataManifest(remote, FakeReleaseGate())
        m.resetFileFailures()
        assertNull(m.verified(path, maxChars = 3))
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), m.releaseCheck())
    }

    @Test
    fun `a fetch that throws for a listed file makes releaseCheck release_unreachable`() = runBlocking {
        val files = mapOf(path to "a: 1")
        val manifest = FakeRemote.manifestFor(files)
        val remote = RemoteText { url ->
            if (url.endsWith("ioc-data.sha256")) manifest else throw java.io.IOException("reset")
        }
        val m = IocDataManifest(remote, FakeReleaseGate())
        m.resetFileFailures()
        assertNull(m.verified(path))
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null), m.releaseCheck())
    }

    @Test
    fun `a mismatch and an unreachable file in one refresh is release_mismatch, and reset clears both`() =
        runBlocking {
            val other = "ioc-data/other.yml"
            val remote = FakeRemote(mapOf(path to "a: 1", other to "b: 1"))
            remote.set(path, "a: 2")
            remote.remove(other)
            val m = IocDataManifest(remote, FakeReleaseGate())
            m.resetFileFailures()
            assertNull(m.verified(other))
            assertEquals(ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null), m.releaseCheck())
            assertNull(m.verified(path))
            assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), m.releaseCheck())

            m.resetFileFailures()
            assertEquals(ReleaseCheck(null, FakeReleaseGate.DEFAULT_INDEX), m.releaseCheck())
            assertNull(m.verified(other))
            m.resetFileFailures()
            assertEquals(ReleaseCheck(null, FakeReleaseGate.DEFAULT_INDEX), m.releaseCheck())
        }
}
