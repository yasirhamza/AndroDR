package com.androdr.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ImportProgressTrackerTest {

    private var now = 0L
    private fun tracker(total: Long?) = ImportProgressTracker(total) { now }

    @Test fun `fraction is capped and monotonic`() {
        val t = tracker(1_000)
        t.onBytes(500)
        assertEquals(0.5f, t.snapshot().fraction!!, 0.0001f)
        t.onBytes(0)
        t.onBytes(-5)
        assertEquals(500L, t.snapshot().bytesRead)
        t.onBytes(500)
        assertEquals("reading exactly the total is 100%", 1.0f, t.snapshot().fraction!!, 0.0f)
    }

    /**
     * F5: a provider that reports too small a size made the bar sit at 100% with "less than a minute
     * left" for the rest of the read. Once more bytes than the total are read, the total is unreliable:
     * the bar turns indeterminate (never a smaller number) and no time left is shown, for good.
     */
    @Test fun `reading past a too-small total turns indeterminate with no time left`() {
        now = 0
        val t = tracker(10)
        repeat(20) { now += 1_000; t.onBytes(1); t.snapshot() }
        val s = t.snapshot()
        assertEquals(20L, s.bytesRead)
        assertNull("indeterminate, not a capped 100%", s.fraction)
        assertNull(s.timeLeftMs)

        val big = tracker(10)
        now += 20_000
        big.onBytes(50)
        assertNull(big.snapshot().fraction)
        assertNull(big.snapshot().timeLeftMs)
    }

    @Test fun `unknown total gives null fraction and null time left`() {
        for (total in listOf(null, 0L, -1L)) {
            now = 0
            val t = tracker(total)
            repeat(60) { now += 1_000; t.onBytes(10_000); t.onRecord() }
            val s = t.snapshot()
            assertNull(s.fraction)
            assertNull(s.timeLeftMs)
            assertNull(s.totalBytes)
            assertEquals(60L, s.records)
            assertEquals(60_000L, s.elapsedMs)
        }
    }

    @Test fun `no time left before 5 percent`() {
        now = 0
        val t = tracker(1_000_000)
        now = 60_000
        t.onBytes(40_000)
        assertNull(t.snapshot().timeLeftMs)
    }

    @Test fun `no time left before 15 seconds`() {
        now = 0
        val t = tracker(1_000_000)
        now = 10_000
        t.onBytes(500_000)
        assertNull(t.snapshot().timeLeftMs)
    }

    @Test fun `time left from steady rate`() {
        now = 0
        val t = tracker(1_000_000)
        repeat(40) { now += 1_000; t.onBytes(10_000); t.snapshot() }
        val left = t.snapshot().timeLeftMs
        assertNotNull(left)
        assertTrue("was $left", kotlin.math.abs((left!! - 60_000L).toDouble()).toLong() <= 1_000L)
    }

    @Test fun `time left is held between once a second samples`() {
        now = 0
        val t = tracker(1_000_000)
        repeat(40) { now += 1_000; t.onBytes(10_000); t.snapshot() }
        val first = t.snapshot().timeLeftMs
        now += 100
        t.onBytes(50_000)
        assertEquals(first, t.snapshot().timeLeftMs)
    }

    @Test fun `time left follows the trailing window not the whole history`() {
        now = 0
        val t = tracker(3_000_000)
        repeat(20) { now += 1_000; t.onBytes(100_000); t.snapshot() }
        repeat(60) { now += 1_000; t.onBytes(1_000); t.snapshot() }
        // Window holds only the slow phase: 940,000 bytes left at 1,000 B/s = 940 s.
        // A whole-history rate would give about 36 s.
        val left = t.snapshot().timeLeftMs!!
        assertTrue("was $left", kotlin.math.abs((left - 940_000L).toDouble()) <= 2_000.0)
    }

    private fun timeLeftAt(bytes: Long, elapsedMs: Long): Long? {
        now = 0
        val t = tracker(1_000_000)
        now = elapsedMs
        t.onBytes(bytes)
        return t.snapshot().timeLeftMs
    }

    @Test fun `both time left gates are inclusive at the boundary`() {
        assertNotNull(timeLeftAt(50_000, 15_000))
        assertNull(timeLeftAt(49_999, 15_000))
        assertNull(timeLeftAt(50_000, 14_999))
        assertNull(timeLeftAt(49_999, 14_999))
    }

    @Test fun `finishing is indeterminate`() {
        now = 0
        val t = tracker(1_000_000)
        repeat(40) { now += 1_000; t.onBytes(10_000); t.snapshot() }
        t.finishing()
        val s = t.snapshot()
        assertEquals(ImportPhase.FINISHING, s.phase)
        assertNull(s.fraction)
        assertNull(s.timeLeftMs)
    }

    // #490: a cancel is accepted until the import's commit (the finishing write) starts. A cancel that
    // landed after the commit would delete a saved import's scan but leave its alerts: neither saved
    // nor aborted. finishing() is only the screen's phase change and does not close cancel.
    @Test fun `finishing is only a phase change and leaves cancel open`() {
        val t = tracker(100)
        t.finishing()
        assertTrue(t.snapshot().cancellable)
        assertTrue("a cancel while finishing, before the commit, is accepted", t.requestCancel())
    }

    @Test fun `cancellable until committing or an accepted cancel`() {
        val fresh = tracker(100)
        assertTrue(fresh.snapshot().cancellable)

        val committed = tracker(100)
        committed.finishing()
        committed.committing()
        assertTrue("no cancel once the commit started", !committed.snapshot().cancellable)
        assertTrue(!committed.requestCancel())

        val cancelled = tracker(100)
        assertTrue(cancelled.requestCancel())
        assertTrue("an accepted cancel is not offered again", !cancelled.snapshot().cancellable)
    }

    @Test fun `committing after an accepted cancel throws instead of committing`() {
        val t = tracker(100)
        t.finishing()
        assertTrue(t.requestCancel())
        val thrown = runCatching { t.committing() }.exceptionOrNull()
        assertTrue("cancellation, not $thrown", thrown is kotlinx.coroutines.CancellationException)
    }

    @Test fun `finishing after an accepted cancel does not throw and stays Stopping`() {
        val t = tracker(100)
        assertTrue(t.requestCancel())
        t.finishing()
        assertEquals("the screen keeps saying Stopping", ImportPhase.STOPPING, t.snapshot().phase)
    }

    // #490 F1: an accepted cancel turns the phase to Stopping at once, an indeterminate bar with no Cancel.
    @Test fun `an accepted cancel reports Stopping, indeterminate and not cancellable`() {
        val t = tracker(100)
        t.onBytes(40)
        assertTrue(t.requestCancel())
        val s = t.snapshot()
        assertEquals(ImportPhase.STOPPING, s.phase)
        assertNull("Stopping is indeterminate", s.fraction)
        assertNull(s.timeLeftMs)
        assertTrue(!s.cancellable)
    }

    @Test fun `a refused cancel leaves the phase alone`() {
        val t = tracker(100)
        t.finishing()
        t.committing()
        assertTrue(!t.requestCancel())
        assertEquals(ImportPhase.FINISHING, t.snapshot().phase)
    }
}
