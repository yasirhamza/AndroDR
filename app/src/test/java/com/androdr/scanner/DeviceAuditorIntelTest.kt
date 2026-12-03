package com.androdr.scanner

import android.content.Context
import com.androdr.data.db.FeedHealthDao
import com.androdr.data.model.FeedHealth
import com.androdr.data.repo.CveRepository
import com.androdr.integrity.FakeFailureRunTracker
import com.androdr.integrity.FailureRun
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.IntegrityStatus
import com.androdr.ioc.FeedHealthRecorder
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

/** The intel_* facts (#245, #238): failure-run durations from feed_health and the run tracker. */
class DeviceAuditorIntelTest {

    private val t0 = 1_000_000_000_000L
    private val hour = 60 * 60 * 1000L
    private val dao = mockk<FeedHealthDao>()
    private val tracker = FakeFailureRunTracker()

    private fun auditor() = DeviceAuditor(
        context = mockk<Context>(relaxed = true),
        cveRepository = mockk<CveRepository>(relaxed = true),
        feedHealthDao = dao,
        runTracker = tracker,
    )

    private fun row(feedId: String, attempt: Long, error: String?) =
        FeedHealth(feedId, lastAttemptAt = attempt, lastSuccessAt = 0, lastError = error, consecutiveFailures = 1)

    @Test
    fun `healthy feeds give zero facts`() = runBlocking {
        coEvery { dao.getAll() } returns listOf(
            row(FeedHealthRecorder.FEED_SIGMA_RULES, t0, null),
            row(FeedHealthRecorder.FEED_PUBLIC_REPO_IOC, t0, null),
        )
        assertEquals(IntegrityStatus.Facts(0L, 0L), auditor().collectIntelFields())
    }

    @Test
    fun `durations come from the rows and both tracked runs`() = runBlocking {
        coEvery { dao.getAll() } returns listOf(
            row(FeedHealthRecorder.FEED_SIGMA_RULES, t0 + 2 * hour, IntegrityReason.SIGNATURE_INVALID.code),
            row(FeedHealthRecorder.FEED_PUBLIC_REPO_IOC, t0 + 3 * hour, IntegrityReason.RELEASE_UNREACHABLE.code),
        )
        tracker.setSince(FailureRun.INTEGRITY, FeedHealthRecorder.FEED_SIGMA_RULES, t0 + hour)
        tracker.setSince(FailureRun.ANY, FeedHealthRecorder.FEED_SIGMA_RULES, t0)
        tracker.setSince(FailureRun.ANY, FeedHealthRecorder.FEED_PUBLIC_REPO_IOC, t0)
        assertEquals(IntegrityStatus.Facts(hour, 3 * hour), auditor().collectIntelFields())
    }

    @Test
    fun `database failure yields zero facts without throwing`() = runBlocking {
        coEvery { dao.getAll() } throws IllegalStateException("db closed")
        assertEquals(IntegrityStatus.Facts(), auditor().collectIntelFields())
    }

    @Test
    fun `facts reach the sigma field map under the taxonomy keys`() {
        val map = com.androdr.data.model.DeviceTelemetry(
            checkId = "device_posture", isTriggered = false,
            intelIntegrityFailureMs = 5L, intelCriticalFailureMs = 7L,
            source = com.androdr.data.model.TelemetrySource.LIVE_SCAN,
        ).toFieldMap()
        assertEquals(5L, map["intel_integrity_failure_ms"])
        assertEquals(7L, map["intel_critical_failure_ms"])
        assertEquals(null, map["intel_integrity_failure"])
    }
}
