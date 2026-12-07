package com.androdr.ui.bugreport

import com.androdr.scanner.ImportController
import com.androdr.scanner.ScanOrchestrator
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * An [ImportController] over [orchestrator] for ViewModel tests: it runs on the (test) main
 * dispatcher, reads no file size and keeps a fixed clock.
 */
internal fun controllerFor(orchestrator: ScanOrchestrator): ImportController =
    ImportController(orchestrator, CoroutineScope(Dispatchers.Main + SupervisorJob()), mockk(relaxed = true)).apply {
        clock = { 0L }
        fileSize = { null }
    }
