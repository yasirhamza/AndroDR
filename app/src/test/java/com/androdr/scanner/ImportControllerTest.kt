package com.androdr.scanner

import android.net.Uri
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    private class Rig(val orchestrator: ScanOrchestrator, val controller: ImportController, val scope: CoroutineScope)

    private fun TestScope.rig(answer: suspend () -> ScanOrchestrator.ArtifactAnalysis): Rig {
        val orchestrator = mockk<ScanOrchestrator> { coEvery { analyzeArtifact(any(), any()) } coAnswers { answer() } }
        val scope = CoroutineScope(UnconfinedTestDispatcher(testScheduler) + SupervisorJob())
        val controller = ImportController(orchestrator, scope, mockk(relaxed = true)).apply {
            clock = { 0L }
            fileSize = { 1_000L }
        }
        return Rig(orchestrator, controller, scope)
    }

    @Test
    fun `start while running returns false and launches nothing`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val r = rig { gate.await() }

        assertTrue(r.controller.start(uri))
        assertFalse("a second import must not start while one runs", r.controller.start(uri))

        coVerify(exactly = 1) { r.orchestrator.analyzeArtifact(any(), any()) }
        r.scope.cancel()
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

        assertEquals(ImportState.Done(analysis), r.controller.state.value)
        assertTrue("the next import may start once one is done", r.controller.start(uri))
        r.scope.cancel()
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
        assertEquals("a late sample never overwrites the end", ImportState.Done(analysis), r.controller.state.value)
        r.scope.cancel()
    }

    @Test
    fun `cancel gives Cancelled`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val r = rig { gate.await() }
        r.controller.start(uri)

        r.controller.cancel()

        assertEquals(ImportState.Cancelled, r.controller.state.value)
        assertTrue("a cancelled import frees the controller", r.controller.start(uri))
        r.scope.cancel()
    }

    @Test
    fun `a cancel once the import is finishing is ignored and the import ends Done`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } coAnswers {
                secondArg<ImportProgressTracker>().finishing()
                gate.await()
            }
        }
        val scope = CoroutineScope(UnconfinedTestDispatcher(testScheduler) + SupervisorJob())
        val controller = ImportController(orchestrator, scope, mockk(relaxed = true)).apply {
            clock = { 0L }
            fileSize = { null }
        }
        controller.start(uri)

        controller.cancel()
        assertTrue("finishing runs to the end", controller.state.value is ImportState.Running)

        gate.complete(analysis)
        assertEquals(ImportState.Done(analysis), controller.state.value)
        scope.cancel()
    }

    @Test
    fun `failure message is capped`() = runTest {
        val r = rig { throw IllegalStateException("x".repeat(ImportController.MAX_ERROR_MESSAGE_LEN + 50)) }

        r.controller.start(uri)

        val message = (r.controller.state.value as ImportState.Failed).message
        assertEquals("x".repeat(ImportController.MAX_ERROR_MESSAGE_LEN) + "…", message)
        r.scope.cancel()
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
        r.scope.cancel()
        bare.scope.cancel()
    }

    @Test
    fun `acknowledge returns an ended import to Idle but never a running one`() = runTest {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val r = rig { gate.await() }
        r.controller.start(uri)
        r.controller.acknowledge()
        assertTrue(r.controller.state.value is ImportState.Running)

        gate.complete(analysis)
        r.controller.acknowledge()
        assertEquals(ImportState.Idle, r.controller.state.value)
        r.scope.cancel()
    }

    @Test
    fun `source gate - the tracker clock is monotonic`() {
        val src = java.io.File("src/main/java/com/androdr/scanner/ImportController.kt").readText()
        assertTrue(src.contains("SystemClock::elapsedRealtime"))
        assertFalse("wall-clock jumps would bend elapsed and time-left", src.contains("currentTimeMillis"))
    }
}
