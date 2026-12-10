package com.androdr.ui.bugreport

import android.net.Uri
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.paging.PagingData
import com.androdr.data.model.ScanResult
import com.androdr.data.model.TelemetryState
import com.androdr.data.repo.FindingsRepository
import com.androdr.data.store.Preflight
import com.androdr.scanner.ImportController
import com.androdr.scanner.ImportPreflight
import com.androdr.scanner.IntrusionLogAnalysisResult
import com.androdr.scanner.IntrusionLogStats
import com.androdr.scanner.ScanOrchestrator
import com.androdr.scanner.WriteResult
import com.androdr.ui.registerHostActivity
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.flowOf
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * #490 re-review: after a stopped or failed import the screen still shows the previous import (the
 * cancel dialog's promise), but labelled as the previous import. It must never word it as the result
 * of the file just picked: a stopped file was not checked, so no "Scan complete — no security
 * signals" (#356: the screen names only what was actually analyzed). A tall screen composes every item.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w411dp-h4000dp")
class BugReportScreenPreviousImportTest {
    private val composeRule = createComposeRule()

    @get:Rule val chain: RuleChain = RuleChain.outerRule(registerHostActivity()).around(composeRule)

    private val uri = mockk<Uri>(relaxed = true)
    private val scan = ScanResult(id = 1L, timestamp = 1L, bugReportFindings = emptyList(),
        riskySideloadCount = 0, knownMalwareCount = 0)
    private val clean = ScanOrchestrator.ArtifactAnalysis.IntrusionLog(
        IntrusionLogAnalysisResult(IntrusionLogStats(3, 1, 2, 0, 0, null, null),
            write = WriteResult(4, 2, 1, TelemetryState.STORED, scan))
    )

    private fun screen(next: suspend () -> ScanOrchestrator.ArtifactAnalysis, body: (BugReportViewModel) -> Unit) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        try {
            val controller = ImportController(
                mockk { coEvery { analyzeArtifact(any(), any()) } coAnswers { next() } },
                scope, mockk(relaxed = true),
            ).apply {
                clock = { 0L }
                fileSize = { _, _ -> null }
            }
            val findings = mockk<FindingsRepository>(relaxed = true) {
                every { forScan(any()) } returns flowOf(PagingData.empty())
                coEvery { shownCount(any()) } returns 0
            }
            val vm = BugReportViewModel(
                controller, mockk<ImportPreflight> { coEvery { check(any()) } returns Preflight.Ok },
                mockk(relaxed = true), findings, savedScans(),
            )
            composeRule.setContent { BugReportScreen(viewModel = vm) }
            body(vm)
        } finally {
            scope.cancel()
        }
    }

    private fun pick(vm: BugReportViewModel) {
        composeRule.runOnIdle { vm.onFilePicked(uri) }
        composeRule.waitForIdle()
    }

    @Test
    fun `a stopped import after a clean one never reads as a clean scan of the stopped file`() {
        val gate = CompletableDeferred<ScanOrchestrator.ArtifactAnalysis>()
        var calls = 0
        screen({ if (calls++ == 0) clean else gate.await() }) { vm ->
            pick(vm)
            composeRule.onNodeWithText(CLEAN_TITLE).assertExists() // the clean import's own result
            composeRule.onNodeWithText(HEADER, substring = true).assertDoesNotExist()

            pick(vm)
            composeRule.runOnIdle { vm.cancelImport() }
            composeRule.waitForIdle()

            composeRule.onNodeWithText(CLEAN_TITLE).assertDoesNotExist()
            composeRule.onNodeWithText("Import stopped. Nothing from it was saved.").assertExists()
            composeRule.onNodeWithText(HEADER, substring = true).assertExists()
            composeRule.onNodeWithText("What was stored").assertExists() // the promise: it stays
            composeRule.onNodeWithText("Intrusion log analyzed").assertDoesNotExist()
            composeRule.onNodeWithText("Previous import: intrusion log").assertExists()
        }
    }

    @Test
    fun `after a failed import earlier results appear only under the previous-import header`() {
        var calls = 0
        screen({ if (calls++ == 0) clean else throw IllegalStateException("unreadable zip") }) { vm ->
            pick(vm)
            pick(vm)

            composeRule.onNodeWithText("Analysis failed").assertExists()
            composeRule.onNodeWithText(HEADER, substring = true).assertExists()
            composeRule.onNodeWithText(CLEAN_TITLE).assertDoesNotExist()
            composeRule.onNodeWithText("Intrusion log analyzed").assertDoesNotExist()
            composeRule.onNodeWithText("Import stopped", substring = true).assertDoesNotExist()
        }
    }

    private companion object {
        const val CLEAN_TITLE = "Scan complete — no security signals detected"
        const val HEADER = "Showing your previous import from"
    }
}
