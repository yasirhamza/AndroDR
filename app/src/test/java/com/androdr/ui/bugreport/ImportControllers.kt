package com.androdr.ui.bugreport

import com.androdr.scanner.ImportController
import com.androdr.scanner.ScanOrchestrator
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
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
        fileSize = { null }
    }

internal fun cancelControllerScopes() = synchronized(controllerScopes) {
    controllerScopes.forEach { it.cancel() }
    controllerScopes.clear()
}
