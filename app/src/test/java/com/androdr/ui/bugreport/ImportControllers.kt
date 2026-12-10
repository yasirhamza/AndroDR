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
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.job
import kotlinx.coroutines.test.TestScope

/** The scopes [controllerFor] made; [cancelControllerScopes] ends them (call it from `@After`). */
private val controllerScopes = mutableListOf<CoroutineScope>()

/**
 * An [ImportController] over [orchestrator] for ViewModel tests whose imports end within the test: it
 * runs on the (test) main dispatcher, reads no file size and keeps a fixed clock.
 */
internal fun controllerFor(orchestrator: ScanOrchestrator): ImportController {
    val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    synchronized(controllerScopes) { controllerScopes += scope }
    return controller(orchestrator, scope)
}

/**
 * Like [controllerFor], for a test that may leave an import running (an import held on a gate): the
 * controller's scope is a child of runTest's backgroundScope, which runTest cancels when the body
 * returns. On an ordinary scope a running import's 250 ms sampler reschedules itself forever and
 * runTest's final run-until-idle never ends; a @After cancel cannot help, since it runs only after.
 */
internal fun TestScope.runningControllerFor(orchestrator: ScanOrchestrator): ImportController = controller(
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

internal fun cancelControllerScopes() = synchronized(controllerScopes) {
    controllerScopes.forEach { it.cancel() }
    controllerScopes.clear()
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
