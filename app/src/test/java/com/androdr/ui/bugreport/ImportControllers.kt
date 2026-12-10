package com.androdr.ui.bugreport

import com.androdr.data.model.ScanResult
import com.androdr.data.repo.ScanRepository
import com.androdr.scanner.ImportController
import io.mockk.coEvery
import io.mockk.every
import com.androdr.scanner.ScanOrchestrator
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.job
import kotlinx.coroutines.test.TestScope

/**
 * An [ImportController] over [orchestrator] for ViewModel tests: it runs on the (test) main dispatcher,
 * reads no file size and keeps a fixed clock. Its scope is a child of runTest's backgroundScope, which
 * runTest cancels when the body returns, so a test may leave an import running (held on a gate). On an
 * ordinary scope a running import's 250 ms sampler reschedules itself forever and runTest's final
 * run-until-idle never ends; a @After cancel cannot help, since it runs only after (F9: the one helper).
 */
internal fun TestScope.controllerFor(orchestrator: ScanOrchestrator): ImportController = controller(
    orchestrator,
    CoroutineScope(
        backgroundScope.coroutineContext + Dispatchers.Main + SupervisorJob(backgroundScope.coroutineContext.job)
    ),
)

private fun controller(orchestrator: ScanOrchestrator, scope: CoroutineScope) =
    ImportController(orchestrator, scope, mockk(relaxed = true)).apply {
        clock = { 0L }
        fileSize = { _, _ -> null }
    }

/** A saved scan as the store reads it back: [id] (and its timestamp) only. */
internal fun scanWithId(id: Long) = ScanResult(
    id = id, timestamp = id, bugReportFindings = emptyList(), riskySideloadCount = 0, knownMalwareCount = 0,
)

/** A [ScanRepository] whose every scan is saved until its id is added to [deleted] (a History delete). */
internal class FakeScans {
    val deleted = MutableStateFlow<Set<Long>>(emptySet())
    val repo: ScanRepository = mockk {
        every { savedScan(any()) } answers {
            val id = firstArg<Long>()
            deleted.map { if (id in it) null else scanWithId(id) }
        }
        coEvery { isSaved(any()) } answers { firstArg<Long>() !in deleted.value }
    }
}

/** A [ScanRepository] in which every scan is saved. */
internal fun savedScans(): ScanRepository = FakeScans().repo
