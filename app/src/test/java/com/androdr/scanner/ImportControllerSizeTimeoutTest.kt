package com.androdr.scanner

import android.net.Uri
import android.os.CancellationSignal
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.job
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * #490 F4: the file-size lookup is a provider call a hostile provider can hold forever, and a binder
 * call ignores Thread.interrupt. The controller serves every import from the app scope, so it waits
 * [ImportController.FILE_SIZE_TIMEOUT_MS] at most, then imports with an unknown total and tells the
 * provider to stop (its CancellationSignal). Robolectric: a real CancellationSignal.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class ImportControllerSizeTimeoutTest {
    private val uri = mockk<Uri>(relaxed = true)
    private val analysis = ScanOrchestrator.ArtifactAnalysis.IntrusionLog(
        IntrusionLogAnalysisResult(IntrusionLogStats(1, 0, 0, 0, 0, null, null))
    )

    @Test
    fun `a lookup that ignores interrupts gives an unknown total within the timeout`() = runTest {
        val released = AtomicBoolean(false)
        var signal: CancellationSignal? = null
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } coAnswers { gate.await() }
        }
        val scope = CoroutineScope(
            backgroundScope.coroutineContext + UnconfinedTestDispatcher(testScheduler) +
                SupervisorJob(backgroundScope.coroutineContext.job)
        )
        val controller = ImportController(orchestrator, scope, mockk(relaxed = true)).apply {
            clock = { 0L }
            // A provider call: blocks on a real thread and swallows every interrupt until released.
            fileSize = { _, s ->
                signal = s
                runInterruptible(Dispatchers.IO) {
                    while (!released.get()) {
                        try {
                            Thread.sleep(1)
                        } catch (_: InterruptedException) {
                            // ignored, as a binder call ignores it
                        }
                    }
                }
                7L
            }
        }
        try {
            controller.start(uri)
            advanceTimeBy(ImportController.FILE_SIZE_TIMEOUT_MS - 1)
            coVerify(exactly = 0) { orchestrator.analyzeArtifact(any(), any()) }

            advanceTimeBy(2)
            runCurrent()

            coVerify(exactly = 1) { orchestrator.analyzeArtifact(any(), any()) }
            val running = (controller.state.value as ImportState.Running).progress
            assertNull("the total is unknown", running.totalBytes)
            assertNull("so the bar is indeterminate", running.fraction)
            assertTrue("the provider is told to stop", signal!!.isCanceled)

            gate.complete(analysis)
            assertEquals(ImportState.Done(null, null, ArtifactType.INTRUSION_LOG, analysis.result.stats),
                controller.state.value)
        } finally {
            released.set(true)
        }
    }

    @Test
    fun `a prompt lookup is used and its signal is left alone`() = runTest {
        var signal: CancellationSignal? = null
        val orchestrator = mockk<ScanOrchestrator> { coEvery { analyzeArtifact(any(), any()) } returns analysis }
        val scope = CoroutineScope(
            backgroundScope.coroutineContext + UnconfinedTestDispatcher(testScheduler) +
                SupervisorJob(backgroundScope.coroutineContext.job)
        )
        var total: Long? = -1L
        coEvery { orchestrator.analyzeArtifact(any(), any()) } coAnswers {
            total = secondArg<ImportProgressTracker>().snapshot().totalBytes
            analysis
        }
        val controller = ImportController(orchestrator, scope, mockk(relaxed = true)).apply {
            clock = { 0L }
            fileSize = { _, s -> signal = s; 5_000L }
        }
        controller.start(uri)
        assertEquals(5_000L, total)
        assertTrue(!signal!!.isCanceled)
    }
}
