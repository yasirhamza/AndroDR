package com.androdr.scanner

import android.net.Uri
import com.androdr.data.model.SecurityLogEvent
import com.androdr.data.model.TelemetrySource
import com.androdr.sigma.IntrusionLogRecordBuilders
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.spyk
import io.mockk.unmockkObject
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * #490: cancelling an import through [ImportController] on a real store (Room in memory, real writer
 * session and rule engine). Nothing of the cancelled import is kept, the previous import stays as it
 * was, and a cancel that lands while the import finishes leaves it either wholly saved or wholly gone.
 */
@RunWith(RobolectricTestRunner::class)
class ImportControllerCancelTest {
    private val engine = spyk(
        IntrusionLogZips.engine(IntrusionLogZips.rule("androdr-il-sec", "security_log", "tag_name", "adb_shell_cmd"))
    )
    private val f = OrchestratorFixture(engine = engine, bugReportAnalyzer = BugReportFixtures.analyzer())
    private val uri = mockk<Uri>(relaxed = true)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Set by the analyzer (an IO thread) and read by the engine hook (another): volatile. */
    @Volatile private var armed = false
    private val cancelsFired = AtomicInteger()
    private val controller = ImportController(f.orchestrator, scope, mockk(relaxed = true)).apply {
        clock = { 0L }
        fileSize = { 10_000L }
    }

    @Before fun setUp() {
        mockkObject(ImportArchive)
        coEvery { ImportArchive.type(any(), any()) } returns ArtifactType.INTRUSION_LOG
    }

    @After fun tearDown() {
        scope.cancel()
        unmockkObject(ImportArchive)
        f.close()
    }

    private fun sec(ts: Long) = SecurityLogEvent(
        timestamp = ts, tag = 210002, tagName = "adb_shell_cmd", securityData = listOf("id$ts"),
        source = TelemetrySource.INTRUSION_LOG_IMPORT, capturedAt = 0L,
    )

    /** Hands [events] to the session as one chunk under [prefix]-keys. */
    private suspend fun handOver(chunks: IntrusionLogChunks, prefix: String, events: List<SecurityLogEvent>) =
        chunks.security(events, IntrusionLogRecordBuilders.securityLog(events, events.indices.map { "$prefix$it" }))

    private fun stats(n: Int) = IntrusionLogScan(IntrusionLogStats(0, 0, n, 0, 0, null, null), emptyList())

    private suspend fun awaitEnd(): ImportState = withTimeout(WAIT_MS) {
        controller.state.first { it !is ImportState.Running && it !is ImportState.Idle }
    }

    /** What import A left: its scan, observations, findings, facts and rows. */
    private suspend fun snapshotOf(scanId: Long) = listOf(
        f.scans().map { it.id },
        f.count("SELECT COUNT(*) FROM scan_record WHERE scanId = $scanId"),
        f.findingsOf(scanId).map { it.ruleId to it.matchContext["timestamp"] }.sortedBy { it.second },
        f.count("SELECT COUNT(*) FROM telemetry_record"),
        f.count("SELECT COUNT(*) FROM forensic_timeline"),
        f.count("SELECT COUNT(*) FROM alert"),
    )

    /** Completes import A (three security events, each a finding) through the controller. */
    private suspend fun importA(): Long {
        coEvery { f.intrusionLogAnalyzer.analyze(any(), any(), any()) } coAnswers {
            handOver(secondArg(), "a", listOf(sec(1L), sec(2L), sec(3L)))
            stats(3)
        }
        assertTrue(controller.start(uri))
        val done = awaitEnd() as ImportState.Done
        val scan = (done.analysis as ScanOrchestrator.ArtifactAnalysis.IntrusionLog).result.write!!.scan
        assertEquals(3, f.findingsOf(scan.id).size)
        return scan.id
    }

    @Test
    fun `cancelling an import keeps the previous import`() = runBlocking {
        val a = importA()
        val before = snapshotOf(a)

        val midChunk = CompletableDeferred<Unit>()
        coEvery { f.intrusionLogAnalyzer.analyze(any(), any(), any()) } coAnswers {
            val chunks = secondArg<IntrusionLogChunks>()
            handOver(chunks, "b", listOf(sec(10L), sec(11L)))
            midChunk.complete(Unit)
            awaitCancellation()
        }
        assertTrue(controller.start(uri))
        withTimeout(WAIT_MS) { midChunk.await() }
        assertEquals("B's first chunk is in its open session", 1L,
            f.count("SELECT COUNT(*) FROM ScanResult WHERE id != $a"))

        controller.cancel()

        assertEquals(ImportState.Cancelled, awaitEnd())
        assertAborted(a, before)
    }

    /** Nothing of a cancelled import is left: A exactly as before (facts, rows, alerts included), no other scan. */
    private suspend fun assertAborted(a: Long, before: List<Any>) {
        assertEquals("A is intact and nothing of B is left (no fact, row or alert)", before, snapshotOf(a))
        assertEquals("B left no scan", 0L, f.count("SELECT COUNT(*) FROM ScanResult WHERE id != $a"))
        assertEquals("B left no observation", 0L, f.count("SELECT COUNT(*) FROM scan_record WHERE scanId != $a"))
        assertEquals("B left no finding", 0L, f.count("SELECT COUNT(*) FROM scan_finding WHERE scanId != $a"))
    }

    /**
     * A cancel that lands once the commit has started is refused, so the import is saved whole. It used to
     * be accepted: the transaction committed, the abort then deleted B's scan but kept its alerts, which
     * pinned B's facts (pinned orphans are visible) — neither saved nor aborted.
     */
    @Test
    fun `a cancel after the commit started is refused and the import ends Done`() = runBlocking {
        val a = importA()
        val before = snapshotOf(a)

        // The analyzer's return starts finishing; the next engine call after it is the correlation pass
        // inside the finishing transaction, after committing(), which is where the cancel lands.
        every { engine.atomCategories() } answers {
            if (armed) {
                armed = false
                cancelsFired.incrementAndGet()
                controller.cancel()
            }
            callOriginal()
        }
        coEvery { f.intrusionLogAnalyzer.analyze(any(), any(), any()) } coAnswers {
            handOver(secondArg(), "b", listOf(sec(10L), sec(11L)))
            armed = true
            stats(2)
        }
        assertTrue(controller.start(uri))

        val end = awaitEnd()
        assertEquals("the cancel hook fired inside the commit (else this test proves nothing)", 1, cancelsFired.get())
        assertTrue("the commit runs to the end: $end", end is ImportState.Done)
        val b = f.scans().map { it.id }.single { it != a }
        assertEquals("A is intact", before.subList(1, 3), snapshotOf(a).subList(1, 3))
        assertEquals("B saved whole: both observations", 2L,
            f.count("SELECT COUNT(*) FROM scan_record WHERE scanId = $b"))
        assertEquals("B saved whole: both findings", 2, f.findingsOf(b).size)
    }

    /**
     * A bug report finishes in two parts: enrichment, rule evaluation and the append, then the commit. A
     * cancel in the first part is accepted: the import ends Cancelled and nothing of it is written.
     */
    @Test
    fun `a cancel while a bug report finishes, before its commit, leaves nothing of it`() = runBlocking {
        val a = importA()
        val before = snapshotOf(a)
        coEvery { ImportArchive.type(any(), any()) } returns ArtifactType.BUG_REPORT
        // Enrichment runs after the analyzer returned (FINISHING, ImportProgressWiringTest) and before the
        // session and its commit.
        coEvery { f.appScanner.collectTelemetry() } answers {
            controller.cancel()
            emptyList()
        }
        assertTrue(controller.start(uri))

        assertEquals(ImportState.Cancelled, awaitEnd())
        assertAborted(a, before)
    }

    /**
     * F8: the commit gate itself, end to end. The cancel reaches only the tracker (the job is never
     * cancelled, as controller.cancel would), so the import runs on to finishing; committing() must throw,
     * or B would be saved. The import ends Cancelled, nothing of it is written and A stays as it was.
     */
    @Test
    fun `an accepted cancel alone stops the commit even when the job runs on`() = runBlocking {
        val a = importA()
        val before = snapshotOf(a)

        coEvery { f.intrusionLogAnalyzer.analyze(any(), any(), any()) } coAnswers {
            handOver(secondArg(), "b", listOf(sec(10L), sec(11L)))
            assertTrue("the cancel is accepted while reading", thirdArg<ImportProgressTracker>().requestCancel())
            stats(2)
        }
        assertTrue(controller.start(uri))

        assertTrue(awaitEnd().isCancelled())
        assertAborted(a, before)
    }

    @Test
    fun `a cancel on the last read before finishing leaves nothing of the import`() = runBlocking {
        val a = importA()
        val before = snapshotOf(a)

        coEvery { f.intrusionLogAnalyzer.analyze(any(), any(), any()) } coAnswers {
            handOver(secondArg(), "b", listOf(sec(10L), sec(11L)))
            // Still reading: the cancel is accepted, so the import must not reach its finishing write.
            controller.cancel()
            stats(2)
        }
        assertTrue(controller.start(uri))

        assertEquals(ImportState.Cancelled, awaitEnd())
        assertAborted(a, before)
    }

    private fun ImportState.isCancelled() = this is ImportState.Cancelled

    private companion object {
        const val WAIT_MS = 20_000L
    }
}

