package com.androdr.ui.bugreport

import android.net.Uri
import com.androdr.scanner.ArtifactType
import com.androdr.scanner.BugReportAnalyzer
import com.androdr.scanner.IntrusionLogAnalysisResult
import com.androdr.scanner.IntrusionLogAnalyzer
import com.androdr.scanner.IntrusionLogStats
import com.androdr.scanner.ScanOrchestrator
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * #342 B1 (surfacing half): the intrusion-log analysis may succeed while the
 * PERSIST fails. When it does, [ScanOrchestrator.analyzeIntrusionLog] rethrows
 * [ScanOrchestrator.IntrusionLogPersistException]; the ViewModel must then show
 * an error and must NOT render the "Intrusion log analyzed — N events" summary
 * card for data that was never saved. The original code swallowed the persist
 * failure and returned the result, so the card rendered on a false success.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class BugReportViewModelIntrusionLogTest {

    private val mainDispatcher = UnconfinedTestDispatcher()

    @Before
    fun setUp() = Dispatchers.setMain(mainDispatcher)

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun stats() = IntrusionLogStats(
        dnsEventCount = 3, connectEventCount = 1, securityEventCount = 2,
        duplicatesCollapsed = 0, malformedLines = 0,
        earliestEventMs = null, latestEventMs = null
    )

    private fun TestScope.vm(orchestrator: ScanOrchestrator) = BugReportViewModel(
        controllerFor(orchestrator), mockk(relaxed = true), mockk(relaxed = true), mockk(relaxed = true),
        savedScans(),
    )

    @Test
    fun `failed persist surfaces an error and no summary card`() = runTest {
        val orchestrator = mockk<ScanOrchestrator>()
        coEvery { orchestrator.analyzeArtifact(any(), any()) } throws
            ScanOrchestrator.IntrusionLogPersistException(RuntimeException("db write failed"))
        val vm = vm(orchestrator)

        vm.analyzeUri(mockk<Uri>(relaxed = true))

        assertNull("no summary card may render for data that was not saved", vm.intrusionLogSummary.value)
        assertNotNull("the persist failure must be surfaced", vm.errorMessage.value)
        assertTrue(
            "the message must be the honest 'failed to save' text: ${vm.errorMessage.value}",
            vm.errorMessage.value!!.contains("failed", ignoreCase = true)
        )
        assertEquals("no findings render on a failed persist", 0, vm.shownCount.value)
        assertTrue(vm.analysisFinished.value)
    }

    @Test
    fun `successful import renders the summary card`() = runTest {
        val orchestrator = mockk<ScanOrchestrator>()
        val result = IntrusionLogAnalysisResult(
            stats = stats()
        )
        coEvery { orchestrator.analyzeArtifact(any(), any()) } returns
            ScanOrchestrator.ArtifactAnalysis.IntrusionLog(result)
        val vm = vm(orchestrator)

        vm.analyzeUri(mockk<Uri>(relaxed = true))

        assertNotNull("a successful import must render the summary card", vm.intrusionLogSummary.value)
        assertEquals(3, vm.intrusionLogSummary.value!!.dnsEventCount)
        assertNull("no error on success", vm.errorMessage.value)
    }

    /**
     * #356: an analysis failure (unreadable/crafted ZIP) must render the error
     * card with NO summary — the same honest treatment as a failed persist.
     * Before the fix the analyzer answered a failed read with an empty result,
     * so this path rendered "Intrusion log analyzed — 0 events" for an import
     * that had in fact deleted the previous one.
     */
    @Test
    fun `a failed analysis surfaces an error and no summary card`() = runTest {
        val orchestrator = mockk<ScanOrchestrator>()
        coEvery { orchestrator.analyzeArtifact(any(), any()) } throws
            IntrusionLogAnalyzer.IntrusionLogAnalysisException(RuntimeException("unreadable zip"))
        val vm = vm(orchestrator)

        vm.analyzeUri(mockk<Uri>(relaxed = true))

        assertNull("no summary card may render for an analysis that failed", vm.intrusionLogSummary.value)
        assertNull("no artifact label may be claimed", vm.analyzedArtifact.value)
        assertNotNull("the analysis failure must be surfaced", vm.errorMessage.value)
        assertTrue(
            "the message must say it failed: ${vm.errorMessage.value}",
            vm.errorMessage.value!!.contains("failed", ignoreCase = true)
        )
        assertEquals("no findings render on a failed analysis", 0, vm.shownCount.value)
        assertTrue(vm.analysisFinished.value)
    }

    // ── #356: the screen must name the artifact that was ACTUALLY analyzed ──
    //
    // One screen accepts both artifacts, so its result copy has to follow the
    // sniffer's routing decision. Without this flow the UI called every import a
    // "system diagnostic", which misidentifies an intrusion log importer's
    // evidence, and a stale label could survive a later failed import.

    @Test
    fun `an intrusion log import records INTRUSION_LOG as the analyzed artifact`() = runTest {
        val orchestrator = mockk<ScanOrchestrator>()
        val result = IntrusionLogAnalysisResult(
            stats = stats()
        )
        coEvery { orchestrator.analyzeArtifact(any(), any()) } returns
            ScanOrchestrator.ArtifactAnalysis.IntrusionLog(result)
        val vm = vm(orchestrator)

        vm.analyzeUri(mockk<Uri>(relaxed = true))

        assertEquals(ArtifactType.INTRUSION_LOG, vm.analyzedArtifact.value)
    }

    @Test
    fun `a bug report import records BUG_REPORT as the analyzed artifact`() = runTest {
        val orchestrator = mockk<ScanOrchestrator>()
        coEvery { orchestrator.analyzeArtifact(any(), any()) } returns
            ScanOrchestrator.ArtifactAnalysis.BugReport(
                BugReportAnalyzer.BugReportAnalysisResult()
            )
        val vm = vm(orchestrator)

        vm.analyzeUri(mockk<Uri>(relaxed = true))

        assertEquals(ArtifactType.BUG_REPORT, vm.analyzedArtifact.value)
    }

    /**
     * #490 F3: a failed import saves nothing and the previous import stays, shown under the error card
     * and under a "Showing your previous import" header ([BugReportViewModel.shownIsPrevious]); the
     * screen then words its label and summary as the previous import's, never as the failed file's
     * (BugReportScreenPreviousImportTest). With no previous import there is no label at all
     * (`a failed analysis surfaces an error and no summary card`).
     */
    @Test
    fun `after a failed analysis earlier results show only as the previous import`() = runTest {
        val orchestrator = mockk<ScanOrchestrator>()
        val result = IntrusionLogAnalysisResult(
            stats = stats()
        )
        coEvery { orchestrator.analyzeArtifact(any(), any()) } returns
            ScanOrchestrator.ArtifactAnalysis.IntrusionLog(result)
        val vm = vm(orchestrator)
        vm.analyzeUri(mockk<Uri>(relaxed = true))
        assertEquals(ArtifactType.INTRUSION_LOG, vm.analyzedArtifact.value)

        coEvery { orchestrator.analyzeArtifact(any(), any()) } throws
            ScanOrchestrator.UnrecognizedArtifactException()
        vm.analyzeUri(mockk<Uri>(relaxed = true))

        assertNotNull(vm.errorMessage.value)
        // #356 intent, restored: no earlier result may read as the failed file's. Whatever of the previous
        // import stays on screen comes under the "Showing your previous import" header.
        assertTrue("previous results are shown only as the previous import", vm.shownIsPrevious.value)
        assertEquals(ArtifactType.INTRUSION_LOG, vm.analyzedArtifact.value)
        assertEquals(stats(), vm.intrusionLogSummary.value)
    }
}
