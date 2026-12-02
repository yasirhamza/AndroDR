package com.androdr.integrity

import com.androdr.ioc.RULES_REPO_BASE_URL
import com.androdr.ioc.RemoteText
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SignedReleaseVerifierTest {
    private val signer = TestSkSigner()
    private val rulesHash = "a".repeat(64)
    private val iocHash = "b".repeat(64)

    private class FakeFloor(var floor: Long = 0L) : ReleaseFloorStore {
        override suspend fun get() = floor
        override suspend fun raiseTo(version: Long) { if (version > floor) floor = version }
    }

    private class FakeRemote(val files: MutableMap<String, String?> = mutableMapOf()) : RemoteText {
        var calls = 0
        override suspend fun get(url: String): String? {
            calls++
            return files[url.removePrefix(RULES_REPO_BASE_URL)]
        }
    }

    private fun indexJson(version: Long = 50, format: Int = 1) =
        """{"format": $format, "version": $version, "manifests": """ +
            """{"rules.sha256": "$rulesHash", "ioc-data.sha256": "$iocHash"}}""" + "\n"

    private fun remoteFor(json: String, sig: String = signer.sign(json.toByteArray())) =
        FakeRemote(mutableMapOf("release.json" to json, "release.json.sig" to sig))

    private fun verifier(
        remote: RemoteText,
        floor: ReleaseFloorStore = FakeFloor(),
        buildMin: Long = 10,
        clock: () -> Long = { 0L },
    ) = SignedReleaseVerifier(remote, floor, listOf(signer.publicKeyBlob), buildMin, clock)

    private fun refusedReason(o: ReleaseOutcome) = (o as ReleaseOutcome.Refused).reason

    @Test fun `valid index and signature verifies`() = runBlocking {
        val o = verifier(remoteFor(indexJson())).current()
        val idx = (o as ReleaseOutcome.Verified).index
        assertEquals(50L, idx.version)
        assertEquals(rulesHash, idx.manifestHashes["rules.sha256"])
    }

    @Test fun `index unreachable gives release_unreachable`() = runBlocking {
        val r = remoteFor(indexJson())
        r.files["release.json"] = null
        assertEquals(IntegrityReason.RELEASE_UNREACHABLE, refusedReason(verifier(r).current()))
        val r2 = remoteFor(indexJson())
        r2.files["release.json.sig"] = null
        assertEquals(IntegrityReason.RELEASE_UNREACHABLE, refusedReason(verifier(r2).current()))
    }

    @Test fun `oversized index refused as unreachable without parsing`() = runBlocking {
        // Validly signed, well-formed, but over 4096 bytes: must be refused on size alone.
        val big = indexJson().trimEnd() + " ".repeat(5000) + "\n"
        val o = verifier(remoteFor(big)).current()
        assertEquals(IntegrityReason.RELEASE_UNREACHABLE, refusedReason(o))
    }

    @Test fun `oversized signature refused as unreachable`() = runBlocking {
        val r = remoteFor(indexJson(), signer.sign(indexJson().toByteArray()) + "\n".repeat(5000))
        assertEquals(IntegrityReason.RELEASE_UNREACHABLE, refusedReason(verifier(r).current()))
    }

    @Test fun `bad signature gives signature_invalid`() = runBlocking {
        val r = remoteFor(indexJson(), signer.sign("something else".toByteArray()))
        assertEquals(IntegrityReason.SIGNATURE_INVALID, refusedReason(verifier(r).current()))
    }

    @Test fun `tampered body gives signature_invalid`() = runBlocking {
        val r = remoteFor(indexJson(version = 50))
        r.files["release.json"] = indexJson(version = 51)
        assertEquals(IntegrityReason.SIGNATURE_INVALID, refusedReason(verifier(r).current()))
    }

    @Test fun `signature by a key that is not baked in gives signature_invalid`() = runBlocking {
        val other = TestSkSigner(seed = 9)
        val r = remoteFor(indexJson(), other.sign(indexJson().toByteArray()))
        assertEquals(IntegrityReason.SIGNATURE_INVALID, refusedReason(verifier(r).current()))
    }

    @Test fun `format 2 gives signature_invalid`() = runBlocking {
        val o = verifier(remoteFor(indexJson(format = 2))).current()
        assertEquals(IntegrityReason.SIGNATURE_INVALID, refusedReason(o))
    }

    @Test fun `version below floor gives rollback_refused`() = runBlocking {
        val o = verifier(remoteFor(indexJson(version = 49)), FakeFloor(50)).current()
        assertEquals(IntegrityReason.ROLLBACK_REFUSED, refusedReason(o))
    }

    @Test fun `version equal to floor is accepted`() = runBlocking {
        assertTrue(verifier(remoteFor(indexJson(version = 50)), FakeFloor(50)).current() is ReleaseOutcome.Verified)
    }

    @Test fun `floor is max of persisted and build minimum`() = runBlocking {
        // build minimum above persisted
        assertEquals(
            IntegrityReason.ROLLBACK_REFUSED,
            refusedReason(verifier(remoteFor(indexJson(version = 50)), FakeFloor(5), buildMin = 60).current()),
        )
        // persisted above build minimum
        assertEquals(
            IntegrityReason.ROLLBACK_REFUSED,
            refusedReason(verifier(remoteFor(indexJson(version = 50)), FakeFloor(70), buildMin = 10).current()),
        )
        // at the larger of the two
        val o = verifier(remoteFor(indexJson(version = 50)), FakeFloor(50), buildMin = 40).current()
        assertTrue(o is ReleaseOutcome.Verified)
    }

    @Test fun `fresh install offline is release_unreachable`() = runBlocking {
        val o = verifier(FakeRemote(), FakeFloor(0)).current()
        assertEquals(IntegrityReason.RELEASE_UNREACHABLE, refusedReason(o))
    }

    @Test fun `floor is not raised by current, only by commit`() = runBlocking {
        val floor = FakeFloor(20)
        val v = verifier(remoteFor(indexJson(version = 50)), floor)
        val idx = (v.current() as ReleaseOutcome.Verified).index
        assertEquals(20L, floor.get())
        v.commit(idx)
        assertEquals(50L, floor.get())
    }

    @Test fun `a clock that goes backwards expires the cache instead of extending it`() = runBlocking {
        var now = 10 * 60 * 1000L
        val r = remoteFor(indexJson())
        val v = verifier(r, clock = { now })
        v.current()
        val afterFirst = r.calls
        now = 0L
        v.current()
        assertTrue("an age below zero is not fresh", r.calls > afterFirst)
    }

    @Test fun `production cache age uses the monotonic clock`() {
        val src = listOf(
            java.io.File("src/main/java/com/androdr/integrity/SignedReleaseVerifier.kt"),
            java.io.File("app/src/main/java/com/androdr/integrity/SignedReleaseVerifier.kt"),
        ).first { it.isFile }.readText()
        val injected = src.substringAfter("@Inject constructor").substringBefore("\n    )")
        assertTrue(injected, "SystemClock::elapsedRealtime" in injected)
        assertTrue("System::currentTimeMillis" !in src)
    }

    @Test fun `verified result cached for 10 minutes, refused never cached`() = runBlocking {
        var now = 0L
        val r = remoteFor(indexJson())
        val v = verifier(r, clock = { now })
        v.current()
        val afterFirst = r.calls
        now = 9 * 60 * 1000L
        v.current()
        assertEquals(afterFirst, r.calls)
        now = 10 * 60 * 1000L + 1
        v.current()
        assertTrue(r.calls > afterFirst)

        val bad = FakeRemote()
        val v2 = verifier(bad)
        v2.current()
        val c = bad.calls
        v2.current()
        assertTrue(bad.calls > c)
        // recovers once the network is back
        bad.files["release.json"] = indexJson()
        bad.files["release.json.sig"] = signer.sign(indexJson().toByteArray())
        assertTrue(v2.current() is ReleaseOutcome.Verified)
    }

    @Test fun `checkManifest matches sha256 of utf8 body`() {
        val body = "abc\ndéf\n"
        val idx = ReleaseIndex(50, mapOf("rules.sha256" to ManifestVerifier.sha256(body), "ioc-data.sha256" to iocHash))
        assertNull(verifier(FakeRemote()).checkManifest(idx, "rules.sha256", body))
    }

    @Test fun `checkManifest mismatch gives release_mismatch`() {
        val hashes = mapOf("rules.sha256" to ManifestVerifier.sha256("abc"), "ioc-data.sha256" to iocHash)
        val idx = ReleaseIndex(50, hashes)
        val v = verifier(FakeRemote())
        assertEquals(IntegrityReason.RELEASE_MISMATCH, v.checkManifest(idx, "rules.sha256", "abd"))
        assertEquals(IntegrityReason.RELEASE_MISMATCH, v.checkManifest(idx, "unknown.sha256", "abc"))
    }

    @Test fun `release keys decode to the real primary key`() {
        val fixtures = File("src/test/resources/release-sig")
        val primaryLine = File(fixtures, "yubikey-primary.pub").readText().trim()
        assertEquals(primaryLine.split(' ').take(2), ReleaseKeys.PRIMARY.split(' ').take(2))
        assertEquals(2, ReleaseKeys.blobs().size)
        assertFalse(ReleaseKeys.blobs()[0].contentEquals(ReleaseKeys.blobs()[1]))
    }

    @Test fun `real yubikey release verifies end to end with baked-in keys`() = runBlocking {
        val dir = File("src/test/resources/release-sig")
        val remote = FakeRemote(
            mutableMapOf(
                "release.json" to File(dir, "yubikey-release.json").readText(),
                "release.json.sig" to File(dir, "yubikey-release.json.sig").readText(),
            ),
        )
        val v = SignedReleaseVerifier(remote, FakeFloor(), ReleaseKeys.blobs(), 0L) { 0L }
        assertTrue(v.current() is ReleaseOutcome.Verified)
    }
}
