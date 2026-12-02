package com.androdr.scanner

import android.content.Context
import com.androdr.data.db.FeedHealthDao
import com.androdr.data.model.FeedHealth
import com.androdr.data.repo.CveRepository
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.IntegrityStatus
import com.androdr.integrity.IntegrityTracker
import com.androdr.ioc.FeedHealthRecorder
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The intel_* posture fields (#245): stale counts via FeedHealthRecorder, failure via IntegrityStatus. */
class DeviceAuditorIntelTest {

    private val now = 1_000_000_000_000L
    private val dao = mockk<FeedHealthDao>()
    private val since = HashMap<String, Long>()
    private val tracker = object : IntegrityTracker {
        override suspend fun since(feedId: String): Long? = since[feedId]
        override suspend fun setSince(feedId: String, since: Long?) = Unit
    }

    private fun auditor() = DeviceAuditor(
        context = mockk<Context>(relaxed = true),
        cveRepository = mockk<CveRepository>(relaxed = true),
        feedHealthDao = dao,
        integrityTracker = tracker,
        clock = { now },
    )

    private fun row(feedId: String, ageMs: Long, error: String? = null, failures: Int = 0) =
        FeedHealth(
            feedId,
            lastAttemptAt = now,
            lastSuccessAt = now - ageMs,
            lastError = error,
            consecutiveFailures = failures,
        )

    @Test
    fun `fresh feeds give zero counts and false`() = runBlocking {
        coEvery { dao.getAll() } returns listOf(
            row(FeedHealthRecorder.FEED_SIGMA_RULES, 1_000L),
            row(FeedHealthRecorder.FEED_PUBLIC_REPO_IOC, 1_000L),
            row(FeedHealthRecorder.FEED_CVE, 1_000L),
        )
        val f = auditor().collectIntelFields()
        assertEquals(0, f.staleFeedCount)
        assertEquals(0, f.staleCriticalCount)
        assertFalse(f.integrityFailure)
    }

    @Test
    fun `stale critical feed counted with STALE_CRITICAL_MS threshold`() = runBlocking {
        coEvery { dao.getAll() } returns listOf(
            row(FeedHealthRecorder.FEED_SIGMA_RULES, FeedHealthRecorder.STALE_CRITICAL_MS + 1),
            row(FeedHealthRecorder.FEED_PUBLIC_REPO_IOC, FeedHealthRecorder.STALE_CRITICAL_MS - 1),
            // Non-critical feed at the critical age is NOT stale (3-day window).
            row(FeedHealthRecorder.FEED_CVE, FeedHealthRecorder.STALE_CRITICAL_MS + 1),
            // Non-critical feed past its own window: stale, not critical.
            row(FeedHealthRecorder.FEED_KNOWN_APPS, FeedHealthRecorder.STALE_MS + 1),
        )
        val f = auditor().collectIntelFields()
        assertEquals(2, f.staleFeedCount)
        assertEquals(1, f.staleCriticalCount)
        assertFalse(f.integrityFailure)
    }

    @Test
    fun `persistent integrity failure sets intel_integrity_failure, a first occurrence does not`() = runBlocking {
        coEvery { dao.getAll() } returns listOf(
            row(FeedHealthRecorder.FEED_SIGMA_RULES, 1_000L, error = IntegrityReason.SIGNATURE_INVALID.code),
        )
        since[FeedHealthRecorder.FEED_SIGMA_RULES] = now
        assertFalse(auditor().collectIntelFields().integrityFailure)
        since[FeedHealthRecorder.FEED_SIGMA_RULES] = now - IntegrityStatus.INTEGRITY_ESCALATE_MS
        assertTrue(auditor().collectIntelFields().integrityFailure)
    }

    @Test
    fun `an old failure not re-observed since does not alarm however late the audit`() = runBlocking {
        val fiveHours = 5 * IntegrityStatus.INTEGRITY_ESCALATE_MS
        coEvery { dao.getAll() } returns listOf(
            FeedHealth(
                FeedHealthRecorder.FEED_SIGMA_RULES, lastAttemptAt = now - fiveHours, lastSuccessAt = 0,
                lastError = IntegrityReason.SIGNATURE_INVALID.code, consecutiveFailures = 1,
            ),
        )
        since[FeedHealthRecorder.FEED_SIGMA_RULES] = now - fiveHours
        assertFalse(auditor().collectIntelFields().integrityFailure)
    }

    @Test
    fun `sustained release mismatch uses the tracker since map`() = runBlocking {
        coEvery { dao.getAll() } returns listOf(
            row(FeedHealthRecorder.FEED_SIGMA_RULES, 1_000L, error = IntegrityReason.RELEASE_MISMATCH.code),
        )
        since[FeedHealthRecorder.FEED_SIGMA_RULES] = now - IntegrityStatus.INTEGRITY_ESCALATE_MS
        assertTrue(auditor().collectIntelFields().integrityFailure)
        since[FeedHealthRecorder.FEED_SIGMA_RULES] = now - 1_000L
        assertFalse(auditor().collectIntelFields().integrityFailure)
    }

    @Test
    fun `database failure yields zero and false without throwing`() = runBlocking {
        coEvery { dao.getAll() } throws IllegalStateException("db closed")
        val f = auditor().collectIntelFields()
        assertEquals(0, f.staleFeedCount)
        assertEquals(0, f.staleCriticalCount)
        assertFalse(f.integrityFailure)
    }

    @Test
    fun `fields reach the sigma field map under the taxonomy keys`() {
        val map = com.androdr.data.model.DeviceTelemetry(
            checkId = "device_posture", isTriggered = false,
            intelStaleFeedCount = 2, intelStaleCriticalCount = 1, intelIntegrityFailure = true,
            source = com.androdr.data.model.TelemetrySource.LIVE_SCAN,
        ).toFieldMap()
        assertEquals(2, map["intel_stale_feed_count"])
        assertEquals(1, map["intel_stale_critical_count"])
        assertEquals(true, map["intel_integrity_failure"])
    }
}
