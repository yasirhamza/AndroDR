package com.androdr.integrity

import com.androdr.data.model.FeedHealth
import com.androdr.ioc.FakeFeedHealthDao
import com.androdr.ioc.FeedHealthRecorder
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The intel facts and, through them, androdr-114's policy (1 h integrity / 36 h any failure, in the
 * rule). Scenarios drive the real recorder, compute the facts with no clock (only the rows count),
 * and evaluate the bundled rule.
 */
class IntegrityStatusTest {

    private val rules = FeedHealthRecorder.FEED_SIGMA_RULES
    private val ioc = FeedHealthRecorder.FEED_PUBLIC_REPO_IOC
    private val minute = 60 * 1000L
    private val hour = 60 * minute
    private val t0 = 10_000_000L

    private fun row(feedId: String, error: String?, attempt: Long = t0) =
        FeedHealth(feedId, lastAttemptAt = attempt, lastSuccessAt = 0, lastError = error, consecutiveFailures = 1)

    // ── Scenario harness ──

    private val dao = FakeFeedHealthDao()
    private val tracker = FakeFailureRunTracker()
    private var now = t0
    private val recorder = FeedHealthRecorder(dao, tracker) { now }

    /** One refresh of [feed] at [at] ending in [reason] (null + [ok]: success or a generic empty result). */
    private suspend fun refresh(at: Long, reason: IntegrityReason?, ok: Boolean = false, feed: String = rules) {
        now = at
        recorder.record(feed, succeeded = { ok }, integrityFailure = { reason }) { Unit }
    }

    private suspend fun facts() = IntegrityStatus.facts(
        dao.getAll(),
        tracker.sinceFor(FailureRun.INTEGRITY, FeedHealthRecorder.CRITICAL_FEEDS),
        tracker.sinceFor(FailureRun.ANY, FeedHealthRecorder.CRITICAL_FEEDS),
    )

    private suspend fun alarm() = IntelRule114.fires(facts())

    @Test
    fun `a single failure audited five hours later with no further refresh is silent`() = runTest {
        refresh(t0, IntegrityReason.SIGNATURE_INVALID)
        now = t0 + 5 * hour
        assertFalse(alarm())
    }

    @Test
    fun `three integrity failures minutes apart are silent`() = runTest {
        refresh(t0, IntegrityReason.SIGNATURE_INVALID)
        refresh(t0 + 2 * minute, IntegrityReason.RELEASE_MISMATCH)
        refresh(t0 + 4 * minute, IntegrityReason.SIGNATURE_INVALID)
        assertEquals(4 * minute, facts().integrityFailureMs)
        assertFalse(alarm())
    }

    @Test
    fun `a fresh install whose first refresh failed is silent`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_UNREACHABLE)
        refresh(t0, IntegrityReason.RELEASE_UNREACHABLE, feed = ioc)
        assertEquals(IntegrityStatus.Facts(0L, 0L), facts())
        assertFalse(alarm())
    }

    @Test
    fun `failures at t0 and t0 plus one hour fire, plus 59 minutes do not`() = runTest {
        refresh(t0, IntegrityReason.SIGNATURE_INVALID)
        refresh(t0 + 59 * minute, IntegrityReason.SIGNATURE_INVALID)
        now = t0 + 10 * hour // however late the audit
        assertFalse(alarm())
        refresh(t0 + hour, IntegrityReason.SIGNATURE_INVALID)
        assertTrue(alarm())
    }

    @Test
    fun `unreachable then one mismatch is silent`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_UNREACHABLE)
        refresh(t0 + 12 * hour, IntegrityReason.RELEASE_MISMATCH)
        assertFalse(alarm())
    }

    @Test
    fun `two mismatches five minutes apart are silent`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_MISMATCH, feed = ioc)
        refresh(t0 + 5 * minute, IntegrityReason.RELEASE_MISMATCH, feed = ioc)
        assertFalse(alarm())
    }

    @Test
    fun `mismatch at t0 and again twelve hours later fires`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_MISMATCH)
        refresh(t0 + 12 * hour, IntegrityReason.RELEASE_MISMATCH)
        assertTrue(alarm())
    }

    @Test
    fun `an integrity failure, a success, then one again two hours later is silent`() = runTest {
        refresh(t0, IntegrityReason.SIGNATURE_INVALID)
        refresh(t0 + hour, null, ok = true)
        refresh(t0 + 3 * hour, IntegrityReason.SIGNATURE_INVALID)
        assertFalse(alarm())
    }

    @Test
    fun `rollback_refused fires only once re-observed an hour later`() = runTest {
        refresh(t0, IntegrityReason.ROLLBACK_REFUSED)
        assertFalse(alarm())
        refresh(t0 + hour, IntegrityReason.ROLLBACK_REFUSED)
        assertTrue(alarm())
    }

    @Test
    fun `mismatch then signature_invalid an hour later fires`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_MISMATCH)
        refresh(t0 + hour, IntegrityReason.SIGNATURE_INVALID)
        assertTrue(alarm())
    }

    @Test
    fun `release_unreachable fires only through the 36 hour any-failure branch`() = runTest {
        refresh(t0, IntegrityReason.RELEASE_UNREACHABLE)
        refresh(t0 + 24 * hour, IntegrityReason.RELEASE_UNREACHABLE)
        assertEquals(0L, facts().integrityFailureMs)
        assertFalse(alarm())
        refresh(t0 + 36 * hour, IntegrityReason.RELEASE_UNREACHABLE)
        assertTrue(alarm())
    }

    @Test
    fun `alternating tampering and dropped connections still fires at 36 hours`() = runTest {
        // Spec 5.7 residual 4: each unreachable resets the integrity run, not the any-failure run.
        for (i in 0..6) {
            val reason = if (i % 2 == 0) IntegrityReason.SIGNATURE_INVALID else IntegrityReason.RELEASE_UNREACHABLE
            refresh(t0 + i * 6 * hour, reason)
        }
        assertTrue(facts().integrityFailureMs < hour)
        assertTrue(alarm())
    }

    @Test
    fun `a success resets the any-failure branch`() = runTest {
        refresh(t0, null, ok = false)
        refresh(t0 + 30 * hour, null, ok = true)
        refresh(t0 + 40 * hour, null, ok = false)
        refresh(t0 + 60 * hour, null, ok = false)
        assertEquals(20 * hour, facts().criticalFailureMs)
        assertFalse(alarm())
    }

    // ── Pure function ──

    @Test
    fun `integrity duration is the re-observed length of the run`() {
        val f = IntegrityStatus.facts(listOf(row(rules, "release_mismatch", t0 + hour)), mapOf(rules to t0), emptyMap())
        assertEquals(hour, f.integrityFailureMs)
    }

    @Test
    fun `no recorded start, no current failure, or an outage reason give zero integrity duration`() {
        assertEquals(0L, IntegrityStatus.facts(listOf(row(rules, "release_mismatch")), emptyMap(), emptyMap())
            .integrityFailureMs)
        assertEquals(0L, IntegrityStatus.facts(listOf(row(rules, null)), mapOf(rules to 0L), emptyMap())
            .integrityFailureMs)
        assertEquals(
            0L,
            IntegrityStatus.facts(listOf(row(rules, "release_unreachable")), mapOf(rules to 0L), emptyMap())
                .integrityFailureMs,
        )
    }

    @Test
    fun `any failing critical row counts toward the any-failure duration`() {
        val f = IntegrityStatus.facts(
            listOf(row(rules, "empty result", t0 + 2 * hour), row(ioc, "release_unreachable", t0 + 5 * hour)),
            emptyMap(),
            mapOf(rules to t0, ioc to t0),
        )
        assertEquals(5 * hour, f.criticalFailureMs)
    }

    @Test
    fun `only the critical feeds are considered`() {
        val cve = FeedHealthRecorder.FEED_CVE
        assertEquals(
            IntegrityStatus.Facts(),
            IntegrityStatus.facts(listOf(row(cve, "signature_invalid", t0 + hour)), mapOf(cve to 0L), mapOf(cve to 0L)),
        )
    }

    @Test
    fun `a start after the attempt never gives a negative duration`() {
        val late = mapOf(rules to t0 + hour)
        val f = IntegrityStatus.facts(listOf(row(rules, "signature_invalid")), late, late)
        assertEquals(IntegrityStatus.Facts(0L, 0L), f)
    }
}
