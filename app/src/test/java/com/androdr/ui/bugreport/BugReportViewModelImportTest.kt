package com.androdr.ui.bugreport

import android.net.Uri
import com.androdr.data.model.ScanResult
import com.androdr.data.model.TelemetryState
import com.androdr.data.store.Preflight
import com.androdr.scanner.BugReportAnalyzer
import com.androdr.scanner.ImportCard
import com.androdr.scanner.ImportController
import com.androdr.scanner.ImportNotice
import com.androdr.scanner.ImportPreflight
import com.androdr.scanner.ImportState
import com.androdr.scanner.IntrusionLogAnalysisResult
import com.androdr.scanner.IntrusionLogStats
import com.androdr.scanner.ScanOrchestrator
import com.androdr.scanner.WriteResult
import io.mockk.coEvery
import io.mockk.coVerify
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

/** A7c: the import preflight dialog gates the import; the import card shows what was stored. */
@OptIn(ExperimentalCoroutinesApi::class)
class BugReportViewModelImportTest {

    @Before fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())

    @After fun tearDown() {
        Dispatchers.resetMain()
    }

    private val scan = ScanResult(
        id = 1L, timestamp = 1L, bugReportFindings = emptyList(),
        riskySideloadCount = 0, knownMalwareCount = 0,
    )
    private val uri = mockk<Uri>(relaxed = true)

    private fun stats(truncated: Boolean = false) = IntrusionLogStats(
        dnsEventCount = 3, connectEventCount = 1, securityEventCount = 2, duplicatesCollapsed = 0,
        malformedLines = 0, earliestEventMs = null, latestEventMs = null, truncated = truncated,
    )

    private fun write(state: TelemetryState = TelemetryState.STORED, space: Long = 0L) =
        WriteResult(4, 2, 1, state, scan, spaceToFree = space)

    private fun orchestratorReturning(result: IntrusionLogAnalysisResult) = mockk<ScanOrchestrator> {
        coEvery { analyzeArtifact(any(), any()) } returns ScanOrchestrator.ArtifactAnalysis.IntrusionLog(result)
    }

    private fun TestScope.vmWith(controller: ImportController, preflight: Preflight) = BugReportViewModel(
        controller, mockk<ImportPreflight> { coEvery { check(any()) } returns preflight },
        mockk(relaxed = true), mockk(relaxed = true), savedScans(),
    )

    private fun vmOn(controller: ImportController, preflight: ImportPreflight) = BugReportViewModel(
        controller, preflight, mockk(relaxed = true), mockk(relaxed = true), savedScans(),
    )

    private fun TestScope.vm(orchestrator: ScanOrchestrator, preflight: Preflight) = BugReportViewModel(
        controllerFor(orchestrator),
        mockk<ImportPreflight> { coEvery { check(any()) } returns preflight },
        mockk(relaxed = true), mockk(relaxed = true), savedScans(),
    )

    @Test
    fun `a tight preflight asks first and imports nothing until Import anyway`() = runTest {
        val orchestrator = orchestratorReturning(IntrusionLogAnalysisResult(stats(), write = write()))
        val vm = vm(orchestrator, Preflight.Tight(estimate = 500L, free = 900L))

        vm.onFilePicked(uri)

        assertEquals(PreflightPrompt(uri, 500L, 900L), vm.preflightPrompt.value)
        coVerify(exactly = 0) { orchestrator.analyzeArtifact(any(), any()) }
        assertNull(vm.analyzedArtifact.value)

        vm.confirmImportAnyway()

        assertNull(vm.preflightPrompt.value)
        coVerify(exactly = 1) { orchestrator.analyzeArtifact(uri, any()) }
        assertNotNull(vm.importCard.value)
    }

    @Test
    fun `an unknown size is offered as unknown, not as zero`() = runTest {
        val orchestrator = orchestratorReturning(IntrusionLogAnalysisResult(stats()))
        val vm = vm(orchestrator, Preflight.Tight(null, 900L))
        vm.onFilePicked(uri)
        assertNull(vm.preflightPrompt.value!!.estimateBytes)
    }

    @Test
    fun `cancelling the preflight imports nothing`() = runTest {
        val orchestrator = orchestratorReturning(IntrusionLogAnalysisResult(stats()))
        val vm = vm(orchestrator, Preflight.Tight(1L, 1L))
        vm.onFilePicked(uri)
        vm.dismissPreflight()
        assertNull(vm.preflightPrompt.value)
        coVerify(exactly = 0) { orchestrator.analyzeArtifact(any(), any()) }
    }

    @Test
    fun `enough space imports without a prompt`() = runTest {
        val orchestrator = orchestratorReturning(IntrusionLogAnalysisResult(stats()))
        val vm = vm(orchestrator, Preflight.Ok)
        vm.onFilePicked(uri)
        assertNull(vm.preflightPrompt.value)
        coVerify(exactly = 1) { orchestrator.analyzeArtifact(uri, any()) }
    }

    @Test
    fun `an intrusion log card shows the write counts and the truncation bound`() = runTest {
        val vm = vm(
            orchestratorReturning(IntrusionLogAnalysisResult(stats(truncated = true), write = write())),
            Preflight.Ok,
        )
        vm.onFilePicked(uri)
        val card = vm.importCard.value!!
        assertEquals(listOf(4, 2, 1), listOf(card.newFacts, card.alreadyStored, card.duplicatesDropped))
        assertEquals(listOf(ImportCard.INTRUSION_LIMIT), card.trippedBounds)
    }

    @Test
    fun `a bug report card shows bound trips and the evaluate-only space message`() = runTest {
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } returns ScanOrchestrator.ArtifactAnalysis.BugReport(
                BugReportAnalyzer.BugReportAnalysisResult(
                    boundTrips = listOf("M: stopped at 9 records"),
                    write = write(TelemetryState.FAILED, space = 123L),
                )
            )
        }
        val vm = vm(orchestrator, Preflight.Ok)
        vm.onFilePicked(uri)
        val card = vm.importCard.value!!
        assertEquals(listOf("M: stopped at 9 records"), card.trippedBounds)
        assertEquals(ImportNotice.LowSpace(4, 123L, null), card.notice)
    }

    /**
     * F3: a failed import saved nothing, and the previous import stays saved: its card stays, under the
     * error. (The card always describes a saved import, never facts of the failed one.)
     */
    @Test
    fun `a failed import shows its error and keeps the previous import's card`() = runTest {
        val orchestrator = orchestratorReturning(IntrusionLogAnalysisResult(stats(), write = write()))
        val vm = vm(orchestrator, Preflight.Ok)
        vm.onFilePicked(uri)
        val previous = vm.importCard.value!!

        coEvery { orchestrator.analyzeArtifact(any(), any()) } throws
            ScanOrchestrator.BugReportPersistException(RuntimeException("disk"))
        vm.onFilePicked(uri)

        assertTrue(vm.errorMessage.value!!.contains("nothing was imported"))
        assertEquals("the previous import's card stays", previous, vm.importCard.value)
        assertEquals(1L, vm.importScanId.value)
    }

    /** F11 (moved from the controller): the error card's text is capped; the raw message is not. */
    @Test
    fun `the error card's message is capped`() = runTest {
        val long = "x".repeat(BugReportViewModel.MAX_ERROR_MESSAGE_LEN + 50)
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } throws IllegalStateException(long)
        }
        val vm = vm(orchestrator, Preflight.Ok)
        vm.onFilePicked(uri)
        assertEquals("x".repeat(BugReportViewModel.MAX_ERROR_MESSAGE_LEN) + "…", vm.errorMessage.value)
        assertEquals("a short message is kept whole", "disk", BugReportViewModel.cardMessage("disk"))
    }

    /** F3: the dialog promises "your previous import stays"; the screen keeps showing it after a cancel. */
    @Test
    fun `a cancelled import keeps showing the previous import`() = runTest {
        val gate = kotlinx.coroutines.CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        var calls = 0
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } coAnswers {
                if (calls++ == 0) {
                    ScanOrchestrator.ArtifactAnalysis.IntrusionLog(IntrusionLogAnalysisResult(stats(), write = write()))
                } else {
                    gate.await()
                }
            }
        }
        val vm = vmWith(controllerFor(orchestrator), Preflight.Ok)
        vm.onFilePicked(uri)
        val previous = vm.importCard.value!!
        vm.onFilePicked(uri)
        assertTrue(vm.isAnalyzing.value)

        vm.cancelImport()

        assertTrue(!vm.isAnalyzing.value)
        assertEquals(previous, vm.importCard.value)
        assertEquals(1L, vm.importScanId.value)
        assertEquals(stats(), vm.intrusionLogSummary.value)
        assertTrue("the previous result is shown, not the empty state", vm.analysisFinished.value)
        assertNull(vm.errorMessage.value)
        assertTrue("it is labelled as the previous import, never as this file's result", vm.shownIsPrevious.value)
        assertEquals("labelled with when it was saved", 1L, vm.previousImportTime.value)
        assertTrue(vm.importStopped.value)
    }

    /** Re-review: the previous import's results are labelled as such only after a failed or stopped import. */
    @Test
    fun `shownIsPrevious only after a failed or stopped import with a previous one`() = runTest {
        val gate = kotlinx.coroutines.CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        var next: suspend () -> ScanOrchestrator.ArtifactAnalysis = { throw IllegalStateException("bad zip") }
        val orchestrator = mockk<ScanOrchestrator> { coEvery { analyzeArtifact(any(), any()) } coAnswers { next() } }
        val vm = vmWith(controllerFor(orchestrator), Preflight.Ok)

        vm.onFilePicked(uri)
        assertNotNull("a first import failed", vm.errorMessage.value)
        assertTrue("no previous import to show", !vm.shownIsPrevious.value)

        next = { gate.await() }
        vm.onFilePicked(uri)
        vm.cancelImport()
        assertTrue(vm.importStopped.value)
        assertTrue("a first import stopped: still nothing previous", !vm.shownIsPrevious.value)
        assertNull(vm.previousImportTime.value)

        next = { ScanOrchestrator.ArtifactAnalysis.IntrusionLog(IntrusionLogAnalysisResult(stats(), write = write())) }
        vm.onFilePicked(uri)
        assertTrue("a Done is this file's own result", !vm.shownIsPrevious.value)
        assertTrue(!vm.importStopped.value)
        assertNull(vm.previousImportTime.value)

        next = { throw IllegalStateException("bad zip") }
        vm.onFilePicked(uri)
        assertTrue("failed with a previous import", vm.shownIsPrevious.value)
        assertEquals(1L, vm.previousImportTime.value)
        assertTrue(!vm.importStopped.value)
    }

    /** F3: a scan deleted in History is gone from this screen too: no card, no link, no export. */
    @Test
    fun `a Done whose scan is deleted shows no card and exports nothing`() = runTest {
        val scans = FakeScans()
        val exporter = mockk<com.androdr.reporting.ReportExporter>(relaxed = true)
        val vm = BugReportViewModel(
            controllerFor(orchestratorReturning(IntrusionLogAnalysisResult(stats(), write = write()))),
            mockk<ImportPreflight> { coEvery { check(any()) } returns Preflight.Ok },
            exporter, mockk(relaxed = true), scans.repo,
        )
        vm.onFilePicked(uri)
        assertNotNull(vm.importCard.value)

        scans.deleted.value = setOf(1L)

        assertNull(vm.importCard.value)
        assertNull(vm.importScanId.value)
        assertNull(vm.intrusionLogSummary.value)
        assertNull(vm.analyzedArtifact.value)
        assertTrue("the empty state, not a clean-result card", !vm.analysisFinished.value)
        vm.exportReport()
        coVerify(exactly = 0) { exporter.export(any(), any()) }
    }

    @Test
    fun `a preflight that throws asks with an unknown size and invents no free-space figure`() = runTest {
        val orchestrator = orchestratorReturning(IntrusionLogAnalysisResult(stats()))
        val vm = BugReportViewModel(
            controllerFor(orchestrator),
            mockk<ImportPreflight> { coEvery { check(any()) } throws IllegalStateException("provider gone") },
            mockk(relaxed = true),
            mockk(relaxed = true),
            savedScans(),
        )
        vm.onFilePicked(uri)
        val prompt = vm.preflightPrompt.value!!
        assertTrue(prompt.sizeUnknown)
        assertNull("0 B free would be made up", prompt.freeBytes)
    }

    @Test
    fun `only a known estimate is presented as low space`() {
        assertTrue(PreflightPrompt(uri, null, 40L shl 30).sizeUnknown)
        assertTrue(!PreflightPrompt(uri, 500L, 600L).sizeUnknown)
    }

    @Test
    fun `the preflight estimate reaches the card of a low-space import`() = runTest {
        val orchestrator = orchestratorReturning(
            IntrusionLogAnalysisResult(stats(), write = write(TelemetryState.FAILED, space = 5L))
        )
        val vm = vm(orchestrator, Preflight.Tight(estimate = 800L, free = 900L))
        vm.onFilePicked(uri)
        vm.confirmImportAnyway()
        assertEquals(ImportNotice.LowSpace(4, 5L, 800L), vm.importCard.value!!.notice)
    }

    @Test
    fun `a second pick while the size check runs is ignored`() = runTest {
        val gate = kotlinx.coroutines.CompletableDeferred<Preflight>()
        val checker = mockk<ImportPreflight> { coEvery { check(any()) } coAnswers { gate.await() } }
        val orchestrator = orchestratorReturning(IntrusionLogAnalysisResult(stats()))
        val vm = vmOn(controllerFor(orchestrator), checker)
        vm.onFilePicked(uri)
        assertTrue(vm.checkingSize.value)
        vm.onFilePicked(uri)
        gate.complete(Preflight.Ok)
        coVerify(exactly = 1) { checker.check(any()) }
        coVerify(exactly = 1) { orchestrator.analyzeArtifact(any(), any()) }
        assertTrue(!vm.checkingSize.value)
    }

    @Test
    fun `a new view model during a running import shows it running`() = runTest {
        val gate = kotlinx.coroutines.CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } coAnswers { gate.await() }
        }
        val controller = controllerFor(orchestrator)
        val preflight = mockk<ImportPreflight> { coEvery { check(any()) } returns Preflight.Ok }
        val first = vmOn(controller, preflight)
        first.onFilePicked(uri)

        // The screen was left and opened again: a new ViewModel over the same app-scoped controller.
        val second = vmOn(controller, preflight)
        assertTrue(second.isAnalyzing.value)
        assertTrue(second.importBusy.value)
        assertNotNull("the running import's progress is shown", second.progress.value)
        assertNull(second.importCard.value)

        second.onFilePicked(uri)
        coVerify(exactly = 1) { orchestrator.analyzeArtifact(any(), any()) }

        gate.complete(
            ScanOrchestrator.ArtifactAnalysis.IntrusionLog(IntrusionLogAnalysisResult(stats(), write = write()))
        )
        assertTrue(!second.isAnalyzing.value)
        assertNull(second.progress.value)
        assertNotNull("the finished import's card is shown", second.importCard.value)
        assertTrue(second.analysisFinished.value)
        assertEquals(1L, second.importScanId.value)
    }

    @Test
    fun `a failing shown-count read shows zero and keeps the import's card`() = runTest {
        val findings = mockk<com.androdr.data.repo.FindingsRepository>(relaxed = true) {
            coEvery { shownCount(any()) } throws IllegalStateException("db gone")
        }
        val vm = BugReportViewModel(
            controllerFor(orchestratorReturning(IntrusionLogAnalysisResult(stats(), write = write()))),
            mockk<ImportPreflight> { coEvery { check(any()) } returns Preflight.Ok },
            mockk(relaxed = true), findings, savedScans(),
        )
        vm.onFilePicked(uri)
        assertEquals(0, vm.shownCount.value)
        assertNotNull(vm.importCard.value)
    }

    @Test
    fun `a pick guarded by the running state is ignored`() = runTest {
        val gate = kotlinx.coroutines.CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } coAnswers { gate.await() }
        }
        val controller = controllerFor(orchestrator)
        val checker = mockk<ImportPreflight> { coEvery { check(any()) } returns Preflight.Ok }
        vmOn(controller, checker).onFilePicked(uri)
        val other = vmOn(controller, checker)

        other.onFilePicked(uri)

        coVerify(exactly = 1) { checker.check(any()) }
        assertTrue("no size check while an import runs", !other.checkingSize.value)
    }

    @Test
    fun `an Import anyway that loses to a running import is ignored`() = runTest {
        // This screen raised its prompt before another screen's import started; confirming now finds the
        // controller busy, so start() returns false and the pick is dropped without touching that import.
        val gate = kotlinx.coroutines.CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } coAnswers { gate.await() }
        }
        val controller = controllerFor(orchestrator)
        val prompting = vmWith(controller, Preflight.Tight(estimate = 500L, free = 900L))
        prompting.onFilePicked(uri)
        assertNotNull(prompting.preflightPrompt.value)
        vmWith(controller, Preflight.Ok).onFilePicked(uri)

        prompting.confirmImportAnyway()

        assertNull(prompting.preflightPrompt.value)
        coVerify(exactly = 1) { orchestrator.analyzeArtifact(any(), any()) }
        assertTrue("the running import is untouched", controller.state.value is ImportState.Running)
        assertTrue(prompting.isAnalyzing.value)
        assertNull(prompting.errorMessage.value)
        gate.complete(ScanOrchestrator.ArtifactAnalysis.IntrusionLog(
            IntrusionLogAnalysisResult(stats(), write = write(TelemetryState.FAILED, space = 5L))
        ))
        assertEquals("the import that ran did not carry the dropped pick's estimate",
            ImportNotice.LowSpace(4, 5L, null), (controller.state.value as ImportState.Done).card!!.notice)
    }

    @Test
    fun `a new view model shows the last failed import`() = runTest {
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } throws ScanOrchestrator.UnrecognizedArtifactException()
        }
        val controller = controllerFor(orchestrator)
        val preflight = mockk<ImportPreflight> { coEvery { check(any()) } returns Preflight.Ok }
        vmOn(controller, preflight).onFilePicked(uri)

        val second = vmOn(controller, preflight)
        assertTrue(second.errorMessage.value!!.startsWith("Not a recognized artifact"))
        assertTrue(second.analysisFinished.value)
    }

    @Test
    fun `cancelImport cancels the running import and claims no finish`() = runTest {
        val gate = kotlinx.coroutines.CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        val orchestrator = mockk<ScanOrchestrator> {
            coEvery { analyzeArtifact(any(), any()) } coAnswers { gate.await() }
        }
        val vm = vmWith(controllerFor(orchestrator), Preflight.Ok)
        vm.onFilePicked(uri)
        assertTrue(vm.isAnalyzing.value)

        vm.cancelImport()

        assertTrue(!vm.isAnalyzing.value)
        assertNull(vm.progress.value)
        assertTrue("a cancelled import is not a finished one", !vm.analysisFinished.value)
        assertNull(vm.errorMessage.value)
        assertNull(vm.importCard.value)
    }

    @Test
    fun `source gate - copy never claims nothing was stored and the unknown size has its own title`() {
        val strings = java.io.File("src/main/res/values/strings.xml").readText()
        assertTrue(strings.contains("import_preflight_title_unknown"))
        assertTrue("no blanket 'keeps no records' promise", !strings.contains("keeps no records"))
        assertTrue("no 'checked but not stored' without the stored count",
            !strings.contains("so the records were checked but not stored"))
        val composables = java.io.File("src/main/java/com/androdr/ui/bugreport/ImportComposables.kt").readText()
        assertTrue(composables.contains("import_preflight_title_unknown"))
    }

    /** F9: every test controller's scope is a backgroundScope child; an unparented one can hang runTest. */
    @Test
    fun `source gate - test controllers never run on an unparented scope`() {
        val helper = listOf("src/test/java", "app/src/test/java").map {
            java.io.File(it, "com/androdr/ui/bugreport/ImportControllers.kt")
        }.first { it.isFile }.readText()
        assertTrue("no SupervisorJob without a parent", !helper.contains("SupervisorJob()"))
        assertTrue("no @After scope cleanup list", !helper.contains("controllerScopes"))
    }

    @Test
    fun `source gate - the file picker goes through the preflight`() {
        val src = java.io.File("src/main/java/com/androdr/ui/bugreport/BugReportScreen.kt").readText()
        assertTrue(src.contains("viewModel.onFilePicked(it)"))
        assertTrue("the picker must not bypass the preflight", !src.contains("viewModel.analyzeUri("))
        val composables = java.io.File("src/main/java/com/androdr/ui/bugreport/ImportComposables.kt").readText()
        assertTrue(composables.contains("import_preflight_anyway"))
    }
}
