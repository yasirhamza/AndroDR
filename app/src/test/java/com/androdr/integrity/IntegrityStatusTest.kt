package com.androdr.integrity

import com.androdr.data.model.FeedHealth
import com.androdr.ioc.FakeFeedHealthDao
import com.androdr.ioc.FeedHealthRecorder
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IntegrityStatusTest {

    private val rules = FeedHealthRecorder.FEED_SIGMA_RULES
    private val ioc = FeedHealthRecorder.FEED_PUBLIC_REPO_IOC
    private val minute = 60 * 1000L
    private val hour = 60 * minute
    private val t0 = 10_000_000L

    private fun row(feedId: String, error: String?, streak: Int) =
        FeedHealth(feedId, lastAttemptAt = 1, lastSuccessAt = 0, lastError = error, consecutiveFailures = streak)

    // ── Scenario harness: real recorder writes, then ask IntegrityStatus at the last write's time ──

    private val dao = FakeFeedHealthDao()
    private val tracker = FakeIntegrityTracker()
    private var now = t0
    private val recorder = FeedHealthRecorder(dao, tracker) { now }

    /** One refresh of [feed] at [at] ending in [reason] (null + [ok]: success or a generic empty result). */
    private suspend fun refresh(at: Long, reason: IntegrityReason?, ok: Boolean = false, feed: String = rules) {
        now = at
        recorder.record(feed, succeeded = { ok }, integrityFailure = { reason }) { Unit }
    }

    private suspend fun alarm() =
        IntegrityStatus.isSecurityFailure(dao.getAll(), tracker.sinceFor(FeedHealthRecorder.CRITICAL_FEEDS), now)

    @Test
    fun `unreachable then one mismatch is not a security failure`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_UNREACHABLE)
        refresh(t0 + 12 * hour, IntegrityReason.RELEASE_MISMATCH)
        assertFalse(alarm())
    }

    @Test
    fun `empty result then one mismatch is not a security failure`() = runTest {
        refresh(t0, null, ok = false)
        refresh(t0 + 12 * hour, IntegrityReason.RELEASE_MISMATCH, feed = rules)
        assertFalse(alarm())
    }

    @Test
    fun `two mismatches five minutes apart are not a security failure`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_MISMATCH, feed = ioc)
        refresh(t0 + 5 * minute, IntegrityReason.RELEASE_MISMATCH, feed = ioc)
        assertFalse(alarm())
    }

    @Test
    fun `mismatch at t0 and again twelve hours later is a security failure`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_MISMATCH)
        refresh(t0 + 12 * hour, IntegrityReason.RELEASE_MISMATCH)
        assertTrue(alarm())
    }

    @Test
    fun `mismatch, success, then mismatch two hours later is not a security failure`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_MISMATCH)
        refresh(t0 + hour, null, ok = true)
        refresh(t0 + 3 * hour, IntegrityReason.RELEASE_MISMATCH)
        assertFalse(alarm())
    }

    @Test
    fun `signature_invalid on its first occurrence is not a security failure`() = runTest {
        // A new release.json with the old .sig is per-file CDN skew for minutes after a publish.
        refresh(t0, IntegrityReason.SIGNATURE_INVALID, feed = ioc)
        assertFalse(alarm())
    }

    @Test
    fun `signature_invalid persisting an hour is a security failure`() = runTest {
        refresh(t0, IntegrityReason.SIGNATURE_INVALID)
        refresh(t0 + hour, IntegrityReason.SIGNATURE_INVALID)
        assertTrue(alarm())
    }

    @Test
    fun `rollback_refused on its first occurrence is not a security failure, after an hour it is`() = runTest {
        refresh(t0, IntegrityReason.ROLLBACK_REFUSED)
        assertFalse(alarm())
        refresh(t0 + hour, IntegrityReason.ROLLBACK_REFUSED)
        assertTrue(alarm())
    }

    @Test
    fun `mismatch then signature_invalid an hour later is a security failure`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_MISMATCH)
        refresh(t0 + hour, IntegrityReason.SIGNATURE_INVALID)
        assertTrue(alarm())
    }

    @Test
    fun `signature_invalid, success, then signature_invalid two hours later is not a security failure`() = runTest {
        refresh(t0, IntegrityReason.SIGNATURE_INVALID)
        refresh(t0 + hour, null, ok = true)
        refresh(t0 + 3 * hour, IntegrityReason.SIGNATURE_INVALID)
        assertFalse(alarm())
    }

    @Test
    fun `release_unreachable never escalates`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_UNREACHABLE)
        refresh(t0 + 24 * hour, IntegrityReason.RELEASE_UNREACHABLE)
        assertFalse(alarm())
    }

    // ── Pure function ──

    @Test
    fun `mismatch escalates exactly at the one-hour boundary`() {
        val rows = listOf(row(rules, "release_mismatch", 1))
        assertFalse(IntegrityStatus.isSecurityFailure(rows, mapOf(rules to t0), t0 + hour - 1))
        assertTrue(IntegrityStatus.isSecurityFailure(rows, mapOf(rules to t0), t0 + hour))
    }

    @Test
    fun `a mismatch with no recorded start never escalates`() {
        assertFalse(IntegrityStatus.isSecurityFailure(listOf(row(rules, "release_mismatch", 9)), emptyMap(), t0))
    }

    @Test
    fun `a start time alone does not alarm without a current mismatch`() {
        assertFalse(IntegrityStatus.isSecurityFailure(listOf(row(rules, null, 0)), mapOf(rules to 0L), t0))
    }

    @Test
    fun `every escalating reason alarms exactly at the one-hour boundary`() {
        for (code in listOf("signature_invalid", "rollback_refused", "release_mismatch")) {
            val rows = listOf(row(rules, code, 1))
            assertFalse(code, IntegrityStatus.isSecurityFailure(rows, mapOf(rules to t0), t0 + hour - 1))
            assertTrue(code, IntegrityStatus.isSecurityFailure(rows, mapOf(rules to t0), t0 + hour))
        }
    }

    @Test
    fun `a security-class reason with no recorded start never escalates`() {
        assertFalse(IntegrityStatus.isSecurityFailure(listOf(row(rules, "rollback_refused", 1)), emptyMap(), t0))
    }

    @Test
    fun `an unreachable release is an outage however long it lasts`() {
        assertFalse(
            IntegrityStatus.isSecurityFailure(listOf(row(rules, "release_unreachable", 10)), mapOf(rules to 0L), t0),
        )
    }

    @Test
    fun `healthy rows, generic failures and empty input are not security failures`() {
        assertFalse(IntegrityStatus.isSecurityFailure(emptyList(), emptyMap(), t0))
        assertFalse(
            IntegrityStatus.isSecurityFailure(listOf(row(rules, null, 0), row(ioc, "empty result", 5)), emptyMap(), t0),
        )
    }

    @Test
    fun `only the critical feeds are considered`() {
        val cve = FeedHealthRecorder.FEED_CVE
        assertFalse(
            IntegrityStatus.isSecurityFailure(
                listOf(row(cve, "signature_invalid", 1), row(cve, "release_mismatch", 1)), mapOf(cve to 0L), t0,
            ),
        )
    }

    @Test
    fun `any one critical row is enough`() {
        assertTrue(
            IntegrityStatus.isSecurityFailure(
                listOf(row(rules, null, 0), row(ioc, "rollback_refused", 1)), mapOf(ioc to t0 - hour), t0,
            ),
        )
    }
}
