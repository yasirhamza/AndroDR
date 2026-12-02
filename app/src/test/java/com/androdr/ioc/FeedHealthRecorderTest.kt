package com.androdr.ioc

import com.androdr.data.db.FeedHealthDao
import com.androdr.data.model.FeedHealth
import com.androdr.integrity.FakeIntegrityTracker
import com.androdr.integrity.IntegrityReason
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import io.mockk.slot
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FeedHealthRecorderTest {

    private fun daoWithPrior(prior: FeedHealth?): Pair<FeedHealthDao, CapturingSlot> {
        val dao = mockk<FeedHealthDao>(relaxed = true)
        coEvery { dao.get(any()) } returns prior
        val slot = slot<FeedHealth>()
        coEvery { dao.upsert(capture(slot)) } returns Unit
        return dao to CapturingSlot(slot)
    }

    private class CapturingSlot(val slot: io.mockk.CapturingSlot<FeedHealth>) {
        val captured: FeedHealth get() = slot.captured
    }

    @Test
    fun `successful count clears failure streak and stamps success`() = runTest {
        val prior = FeedHealth("f", lastAttemptAt = 1, lastSuccessAt = 1, lastError = "x", consecutiveFailures = 3)
        val (dao, cap) = daoWithPrior(prior)
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        val result = recorder.recordCount("f") { 42 }

        assertEquals(42, result)
        val row = cap.captured
        assertEquals(0, row.consecutiveFailures)
        assertNull(row.lastError)
        assertTrue("lastSuccessAt should advance", row.lastSuccessAt >= prior.lastSuccessAt)
        assertEquals(row.lastAttemptAt, row.lastSuccessAt)
    }

    @Test
    fun `zero count is a failure that preserves prior success and increments streak`() = runTest {
        val prior = FeedHealth("f", lastAttemptAt = 100, lastSuccessAt = 100, lastError = null, consecutiveFailures = 2)
        val (dao, cap) = daoWithPrior(prior)
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        val result = recorder.recordCount("f") { 0 }

        assertEquals(0, result)
        val row = cap.captured
        assertEquals(3, row.consecutiveFailures)
        assertEquals("empty result", row.lastError)
        assertEquals("prior success preserved", 100L, row.lastSuccessAt)
        assertTrue("attempt advances past prior", row.lastAttemptAt >= prior.lastAttemptAt)
    }

    @Test
    fun `thrown exception is recorded as failure, not propagated, returns null`() = runTest {
        val prior = FeedHealth("f", lastAttemptAt = 5, lastSuccessAt = 5, lastError = null, consecutiveFailures = 0)
        val (dao, cap) = daoWithPrior(prior)
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        val result = recorder.record<Int>("f", succeeded = { true }) { error("boom") }

        assertNull(result)
        val row = cap.captured
        assertEquals(1, row.consecutiveFailures)
        assertEquals("fixed form, never exception text (#236)", "exception:IllegalStateException", row.lastError)
        assertEquals("prior success preserved on exception", 5L, row.lastSuccessAt)
    }

    @Test
    fun `first-ever failure leaves lastSuccessAt at zero`() = runTest {
        val (dao, cap) = daoWithPrior(null)
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        recorder.recordCount("newfeed") { 0 }

        assertEquals(0L, cap.captured.lastSuccessAt)
        assertEquals(1, cap.captured.consecutiveFailures)
    }

    @Test
    fun `non-empty list succeeds via custom predicate`() = runTest {
        val (dao, cap) = daoWithPrior(null)
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        val result = recorder.record("f", succeeded = { it.isNotEmpty() }) { listOf(1, 2, 3) }

        assertEquals(listOf(1, 2, 3), result)
        assertEquals(0, cap.captured.consecutiveFailures)
        coVerify { dao.upsert(any()) }
    }

    @Test
    fun `successful fetch whose health upsert throws still returns the result`() = runTest {
        // A DB-write failure must NOT turn a genuine success into a discarded null.
        val dao = mockk<FeedHealthDao>(relaxed = true)
        coEvery { dao.get(any()) } returns null
        coEvery { dao.upsert(any()) } throws RuntimeException("db locked")
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        val result = recorder.recordCount("f") { 42 }

        assertEquals("success preserved despite failed health write", 42, result)
    }

    @Test
    fun `DB read failure on the failure path does not propagate`() = runTest {
        // The recorder must never abort the caller's refresh, even if the health
        // DB itself is unhealthy while recording a feed failure.
        val dao = mockk<FeedHealthDao>(relaxed = true)
        coEvery { dao.get(any()) } throws RuntimeException("db corrupt")
        coEvery { dao.upsert(any()) } returns Unit
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        val result = recorder.recordCount("f") { 0 } // empty → failure path → get() throws

        assertEquals(0, result) // returned normally, no exception escaped
    }

    @Test
    fun `every feed id has a label and isStale honors critical threshold plus streak`() {
        val ids = listOf(
            FeedHealthRecorder.FEED_INDICATORS, FeedHealthRecorder.FEED_KNOWN_APPS,
            FeedHealthRecorder.FEED_PUBLIC_REPO_IOC, FeedHealthRecorder.FEED_OEM_PREFIXES,
            FeedHealthRecorder.FEED_BRAND_REGISTRY,
            FeedHealthRecorder.FEED_TRACKER_REGISTRY,
            FeedHealthRecorder.FEED_SIGMA_RULES, FeedHealthRecorder.FEED_CVE,
        )
        // Drift guard: a new feed id without a label would ship the raw id to users.
        ids.forEach { assertTrue("no label for $it", FeedHealthRecorder.FEED_LABELS.containsKey(it)) }

        val now = 100L * 24 * 60 * 60 * 1000
        // Fresh + no failures → not stale.
        assertTrue(!FeedHealthRecorder.isStale(FeedHealthRecorder.FEED_CVE, now, 0, now))
        // A hard-failure streak flags stale even with a recent success.
        assertTrue(FeedHealthRecorder.isStale(FeedHealthRecorder.FEED_CVE, now, 3, now))
        // Critical feed uses the tighter window: 2 days stale for critical, not for non-critical.
        val twoDaysAgo = now - 2L * 24 * 60 * 60 * 1000
        assertTrue(FeedHealthRecorder.isStale(FeedHealthRecorder.FEED_SIGMA_RULES, twoDaysAgo, 0, now))
        assertTrue(!FeedHealthRecorder.isStale(FeedHealthRecorder.FEED_INDICATORS, twoDaysAgo, 0, now))
    }

    @Test
    fun `an integrity reason replaces the generic failure in a single write`() = runTest {
        val prior = FeedHealth("f", lastAttemptAt = 7, lastSuccessAt = 7, lastError = null, consecutiveFailures = 1)
        val (dao, cap) = daoWithPrior(prior)
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        val result = recorder.record(
            "f",
            succeeded = { it.isNotEmpty() },
            integrityFailure = { IntegrityReason.RELEASE_MISMATCH },
        ) { emptyList<Int>() }

        assertEquals(emptyList<Int>(), result)
        coVerify(exactly = 1) { dao.upsert(any()) }
        assertEquals("release_mismatch", cap.captured.lastError)
        assertEquals(2, cap.captured.consecutiveFailures)
        assertEquals("prior success preserved", 7L, cap.captured.lastSuccessAt)
    }

    @Test
    fun `an integrity reason overrides an otherwise successful result`() = runTest {
        val (dao, cap) = daoWithPrior(null)
        val recorder = FeedHealthRecorder(dao, FakeIntegrityTracker())

        recorder.record("f", succeeded = { true }, integrityFailure = { IntegrityReason.SIGNATURE_INVALID }) { 3 }

        coVerify(exactly = 1) { dao.upsert(any()) }
        assertEquals("signature_invalid", cap.captured.lastError)
        assertEquals(0L, cap.captured.lastSuccessAt)
    }

    // ── release_mismatch start time (the escalation clock) ──

    private val critical = FeedHealthRecorder.FEED_SIGMA_RULES

    private suspend fun FeedHealthRecorder.write(feedId: String, reason: IntegrityReason?, ok: Boolean = false) {
        record(feedId, succeeded = { ok }, integrityFailure = { reason }) { Unit }
    }

    @Test
    fun `the first mismatch starts the clock and a repeat keeps the original start`() = runTest {
        val tracker = FakeIntegrityTracker()
        var now = 100L
        val recorder = FeedHealthRecorder(FakeFeedHealthDao(), tracker) { now }

        recorder.write(critical, IntegrityReason.RELEASE_MISMATCH)
        now = 900L
        recorder.write(critical, IntegrityReason.RELEASE_MISMATCH)

        assertEquals(100L, tracker.since(critical))
    }

    @Test
    fun `any integrity reason starts the clock`() = runTest {
        for (reason in listOf(IntegrityReason.SIGNATURE_INVALID, IntegrityReason.ROLLBACK_REFUSED)) {
            val tracker = FakeIntegrityTracker()
            FeedHealthRecorder(FakeFeedHealthDao(), tracker) { 7L }.write(critical, reason)
            assertEquals(reason.code, 7L, tracker.since(critical))
        }
    }

    @Test
    fun `the clock keeps its start while consecutive writes change integrity reason`() = runTest {
        val tracker = FakeIntegrityTracker()
        var now = 100L
        val recorder = FeedHealthRecorder(FakeFeedHealthDao(), tracker) { now }

        recorder.write(critical, IntegrityReason.RELEASE_MISMATCH)
        now = 200L
        recorder.write(critical, IntegrityReason.SIGNATURE_INVALID)
        now = 300L
        recorder.write(critical, IntegrityReason.ROLLBACK_REFUSED)

        assertEquals(100L, tracker.since(critical))
    }

    @Test
    fun `any other write clears the integrity clock`() = runTest {
        for (other in listOf<suspend FeedHealthRecorder.() -> Unit>(
            { write(critical, null, ok = true) },
            { write(critical, null, ok = false) },
            { write(critical, IntegrityReason.RELEASE_UNREACHABLE) },
            { record<Int>(critical, succeeded = { true }) { error("boom") } },
        )) {
            val tracker = FakeIntegrityTracker()
            val recorder = FeedHealthRecorder(FakeFeedHealthDao(), tracker) { 5L }
            recorder.write(critical, IntegrityReason.SIGNATURE_INVALID)
            recorder.other()
            assertNull(tracker.since(critical))
        }
    }

    @Test
    fun `a failed health write leaves the integrity clock unchanged`() = runTest {
        val dao = mockk<FeedHealthDao>(relaxed = true)
        coEvery { dao.get(any()) } returns null
        coEvery { dao.upsert(any()) } throws RuntimeException("db locked")
        val tracker = FakeIntegrityTracker()

        FeedHealthRecorder(dao, tracker) { 5L }.write(critical, IntegrityReason.RELEASE_MISMATCH)

        assertNull(tracker.since(critical))
    }

    @Test
    fun `non-critical feeds never touch the integrity clock`() = runTest {
        val tracker = FakeIntegrityTracker()
        FeedHealthRecorder(FakeFeedHealthDao(), tracker) { 5L }
            .write(FeedHealthRecorder.FEED_CVE, IntegrityReason.RELEASE_MISMATCH)
        assertTrue(tracker.values.isEmpty())
    }

    @Test
    fun `a mismatch row with no recorded start gets one on the next mismatch and then escalates`() = runTest {
        // Row already release_mismatch (an earlier build, or a lost tracker write), tracker empty.
        val dao = FakeFeedHealthDao()
        dao.upsert(FeedHealth(critical, lastAttemptAt = 1, lastSuccessAt = 0, lastError = "release_mismatch",
            consecutiveFailures = 3))
        val tracker = FakeIntegrityTracker()
        var now = 1_000L
        val recorder = FeedHealthRecorder(dao, tracker) { now }

        recorder.write(critical, IntegrityReason.RELEASE_MISMATCH)
        assertEquals(1_000L, tracker.since(critical))

        now += com.androdr.integrity.IntegrityStatus.INTEGRITY_ESCALATE_MS
        recorder.write(critical, IntegrityReason.RELEASE_MISMATCH)
        assertEquals("a repeat keeps the repaired start", 1_000L, tracker.since(critical))
        assertTrue(
            com.androdr.integrity.IntegrityStatus.isSecurityFailure(
                dao.getAll(), tracker.sinceFor(FeedHealthRecorder.CRITICAL_FEEDS),
            ),
        )
    }
}
