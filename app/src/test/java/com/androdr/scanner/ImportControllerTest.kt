package com.androdr.scanner

import android.net.Uri
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.job
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * #490: the import job is owned by the app-scoped [ImportController], not by the screen's ViewModel,
 * so leaving the screen never cancels it. One import at a time; Done, Failed and Cancelled are its
 * ends, and a failure's message is capped for the error card.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ImportControllerTest {
    private val uri = mockk<Uri>(relaxed = true)
    private val analysis = ScanOrchestrator.ArtifactAnalysis.IntrusionLog(
        IntrusionLogAnalysisResult(IntrusionLogStats(1, 0, 0, 0, 0, null, null))
    )
    private val done = ImportState.Done(null, null, ArtifactType.INTRUSION_LOG, analysis.result.stats)

    private class Rig(val orchestrator: ScanOrchestrator, val controller: ImportController)

    /**
     * The controller's scope, a child of runTest's backgroundScope: runTest cancels it when the test body
     * returns, without first running the scheduler until idle. A test that leaves an import running
     * otherwise never ends: its 250 ms sampler reschedules itself forever, so runTest's final
     * run-until-idle spins (a @After cancel never runs, because runTest never returns).
     */
    private fun TestScope.controllerScope(dispatcher: CoroutineDispatcher): CoroutineScope = CoroutineScope(
        backgroundScope.coroutineContext + dispatcher + SupervisorJob(backgroundScope.coroutineContext.job)
    )

    private fun TestScope.rig(
        dispatcher: CoroutineDispatcher = UnconfinedTestDispatcher(testScheduler),
        answer: suspend (ImportProgressTracker) -> ScanOrchestrator.ArtifactAnalysis,
    ): Rig {
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } coAnswers { answer(secondArg()) }
        }
        val scope = controllerScope(dispatcher)
        val controller = ImportController(orchestrator, scope, mockk(relaxed = true)).apply {
            clock = { 0L }
            fileSize = { _, _ -> 1_000L }
        }
        return Rig(orchestrator, controller)
    }

    @Test
    fun `start while running returns false and launches nothing`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val r = rig { gate.await() }

        assertTrue(r.controller.start(uri))
        assertFalse("a second import must not start while one runs", r.controller.start(uri))

        coVerify(exactly = 1) { r.orchestrator.analyzeArtifact(any(), any()) }
    }

    @Test
    fun `state goes Running then Done`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val r = rig { gate.await() }
        assertEquals(ImportState.Idle, r.controller.state.value)

        r.controller.start(uri)
        val running = r.controller.state.value as ImportState.Running
        assertEquals("the total is the file size", 1_000L, running.progress.totalBytes)

        gate.complete(analysis)

        assertEquals(done, r.controller.state.value)
        assertTrue("the next import may start once one is done", r.controller.start(uri))
    }

    @Test
    fun `the running state is resampled while the import runs and stops once it ends`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        var now = 0L
        val r = rig { gate.await() }
        r.controller.clock = { now }
        r.controller.start(uri)

        now = 400L
        advanceTimeBy(ImportController.SAMPLE_INTERVAL_MS + 1)
        runCurrent()
        assertEquals(400L, (r.controller.state.value as ImportState.Running).progress.elapsedMs)

        gate.complete(analysis)
        advanceTimeBy(ImportController.SAMPLE_INTERVAL_MS * 4)
        assertEquals("a late sample never overwrites the end", done, r.controller.state.value)
    }

    @Test
    fun `cancel gives Cancelled`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val r = rig { gate.await() }
        r.controller.start(uri)

        r.controller.cancel()

        assertEquals(ImportState.Cancelled(), r.controller.state.value)
        assertTrue("a cancelled import frees the controller", r.controller.start(uri))
    }

    @Test
    fun `a cancel while finishing, before the commit, gives Cancelled`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val r = rig { tracker ->
            tracker.finishing()
            gate.await()
            tracker.committing()
            analysis
        }
        r.controller.start(uri)

        r.controller.cancel()

        assertEquals(ImportState.Cancelled(), r.controller.state.value)
    }

    @Test
    fun `a cancel once the commit started is ignored and the import ends Done`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val r = rig { tracker ->
            tracker.finishing()
            tracker.committing()
            gate.await()
        }
        r.controller.start(uri)
        assertFalse("the screen hides Cancel", (r.controller.state.value as ImportState.Running).progress.cancellable)

        r.controller.cancel()
        assertTrue("the commit runs to the end", r.controller.state.value is ImportState.Running)

        gate.complete(analysis)
        assertEquals(done, r.controller.state.value)
    }

    /**
     * F1: the job's cancel stops the sampler at once, so the cancel itself must publish the Stopping
     * state; otherwise the last Running(cancellable) sample stays on screen, Cancel included, until the
     * import has unwound (seconds for a large file).
     */
    @Test
    fun `an accepted cancel shows Stopping at once, before the import ends`() = runTest {
        val gate = CompletableDeferred<Unit>()
        val r = rig { tracker ->
            // Unwinding takes a while and does not notice the cancel until its commit gate.
            withContext(NonCancellable) { gate.await() }
            tracker.committing()
            analysis
        }
        r.controller.start(uri)

        r.controller.cancel()

        val stopping = (r.controller.state.value as ImportState.Running).progress
        assertEquals(ImportPhase.STOPPING, stopping.phase)
        assertFalse("no second Cancel", stopping.cancellable)
        assertNull("Stopping is indeterminate", stopping.fraction)

        gate.complete(Unit)
        assertTrue(r.controller.state.value.isCancelled())
    }

    /**
     * F1: a cancel before the size lookup returned (no tracker yet) also shows Stopping at once. The
     * scope runs on a standard test dispatcher, so the job ends only when the scheduler runs: the state
     * in between is what the screen shows.
     */
    @Test
    fun `a cancel before the tracker exists shows Stopping and the import never starts reading`() = runTest {
        val sizeGate = CompletableDeferred<Long?>()
        val r = rig(StandardTestDispatcher(testScheduler)) { analysis }
        r.controller.fileSize = { _, _ -> sizeGate.await() }
        r.controller.start(uri)
        runCurrent()
        assertTrue((r.controller.state.value as ImportState.Running).progress.cancellable)

        r.controller.cancel()

        val stopping = (r.controller.state.value as ImportState.Running).progress
        assertEquals(ImportPhase.STOPPING, stopping.phase)
        assertFalse(stopping.cancellable)

        runCurrent()
        assertTrue("ended: ${r.controller.state.value}", r.controller.state.value.isCancelled())
        sizeGate.complete(1_000L)
        runCurrent()
        coVerify(exactly = 0) { r.orchestrator.analyzeArtifact(any(), any()) }
    }

    /** F11: the controller keeps the message (bounded generously); the screen caps what it shows. */
    @Test
    fun `failure message is kept, bounded only generously`() = runTest {
        val r = rig { throw IllegalStateException("x".repeat(500)) }
        r.controller.start(uri)
        assertEquals("x".repeat(500), (r.controller.state.value as ImportState.Failed).message)

        val huge = rig { throw IllegalStateException("y".repeat(ImportController.MAX_KEPT_MESSAGE_LEN + 50)) }
        huge.controller.start(uri)
        assertEquals("y".repeat(ImportController.MAX_KEPT_MESSAGE_LEN),
            (huge.controller.state.value as ImportState.Failed).message)
    }

    @Test
    fun `a short failure message is kept whole and a message-less one is named by its class`() = runTest {
        val r = rig { throw ScanOrchestrator.BugReportPersistException(RuntimeException("disk")) }
        r.controller.start(uri)
        assertEquals(
            ImportState.Failed("Bug report analyzed, but saving it failed — nothing was imported."),
            r.controller.state.value,
        )

        val bare = rig { throw IllegalArgumentException() }
        bare.controller.start(uri)
        assertEquals(ImportState.Failed("IllegalArgumentException"), bare.controller.state.value)
    }

    /** F3: a cancelled or failed import keeps the last saved import, which the screen goes on showing. */
    @Test
    fun `a cancelled or failed import carries the last Done as previous`() = runTest {
        var next: suspend (ImportProgressTracker) -> ScanOrchestrator.ArtifactAnalysis = { analysis }
        val r = rig { next(it) }
        r.controller.start(uri)
        val a = r.controller.state.value as ImportState.Done

        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        next = { gate.await() }
        r.controller.start(uri)
        r.controller.cancel()
        assertEquals(ImportState.Cancelled(previous = a), r.controller.state.value)

        next = { throw IllegalStateException("bad file") }
        r.controller.start(uri)
        assertEquals("a cancel in between does not lose it", ImportState.Failed("bad file", previous = a),
            r.controller.state.value)
    }

    /** F3: Done keeps the small summary the screen needs, never the analysis (its telemetry bundle). */
    @Test
    fun `Done holds only the small summary, never the analysis`() {
        val fieldTypes = ImportState.Done::class.java.declaredFields
            .filterNot { java.lang.reflect.Modifier.isStatic(it.modifiers) }.map { it.type }.toSet()
        assertEquals(
            setOf(java.lang.Long::class.java, ImportCard::class.java, ArtifactType::class.java,
                IntrusionLogStats::class.java),
            fieldTypes,
        )
    }

    @Test
    fun `source gate - the tracker clock is monotonic`() {
        val src = java.io.File("src/main/java/com/androdr/scanner/ImportController.kt").readText()
        assertTrue(src.contains("SystemClock::elapsedRealtime"))
        assertFalse("wall-clock jumps would bend elapsed and time-left", src.contains("currentTimeMillis"))
    }

    private fun ImportState.isCancelled() = this is ImportState.Cancelled
}
