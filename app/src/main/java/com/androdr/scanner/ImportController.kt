package com.androdr.scanner

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import androidx.annotation.VisibleForTesting
import com.androdr.di.ApplicationScope
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import javax.inject.Inject
import javax.inject.Singleton

/** Where the artifact import is: none yet, running with its progress, or how the last one ended. */
sealed interface ImportState {
    data object Idle : ImportState
    data class Running(val progress: ImportProgress) : ImportState

    /** [estimateBytes]: the storage preflight's estimate the import was started with, for its card. */
    data class Done(val analysis: ScanOrchestrator.ArtifactAnalysis, val estimateBytes: Long? = null) : ImportState
    data class Failed(val message: String) : ImportState
    data object Cancelled : ImportState
}

/**
 * #490: owns the artifact-import job on the application scope, so leaving the import screen never
 * cancels it; a screen observes [state]. One import runs at a time. While it runs, its progress is
 * sampled into [state] every [SAMPLE_INTERVAL_MS]; it ends Done, Failed (message capped for the
 * error card) or Cancelled ([cancel], or the process scope ending). A cancel is accepted until the
 * import's commit starts ([ImportProgressTracker.requestCancel]); once committing it runs to the end.
 */
@Singleton
class ImportController @Inject constructor(
    private val orchestrator: ScanOrchestrator,
    @ApplicationScope private val scope: CoroutineScope,
    @ApplicationContext private val context: Context,
) {
    // Test seams: Hilt cannot inject function types. Production never assigns them. The clock is
    // monotonic, so a wall-clock change cannot bend elapsed time or the time-left estimate.
    @VisibleForTesting internal var clock: () -> Long = SystemClock::elapsedRealtime
    @VisibleForTesting internal var fileSize: suspend (Uri) -> Long? = { ImportArchive.fileSize(context, it) }

    private val lock = Any()
    private var job: Job? = null
    private var tracker: ImportProgressTracker? = null
    private var cancelRequested = false

    private val _state = MutableStateFlow<ImportState>(ImportState.Idle)
    val state: StateFlow<ImportState> = _state.asStateFlow()

    /**
     * Starts importing [uri] on the application scope; false (and nothing launched) while an import
     * runs. [estimateBytes] is the storage preflight's estimate, carried to [ImportState.Done].
     */
    fun start(uri: Uri, estimateBytes: Long? = null): Boolean {
        synchronized(lock) {
            if (job != null) return false
            tracker = null
            cancelRequested = false
            _state.value = ImportState.Running(
                ImportProgress(ImportPhase.READING, 0L, null, 0L, 0L, null, null, cancellable = true)
            )
            val launched = scope.launch { run(uri, estimateBytes) }
            job = launched
            // Runs even when the job is cancelled before it starts, so the controller is always freed.
            launched.invokeOnCompletion { cause ->
                _state.update {
                    when {
                        it !is ImportState.Running -> it
                        // A job that ends normally has already set Done or Failed in run(), so Running with
                        // no cause cannot happen; were it to, Cancelled (the job is gone) beats a screen
                        // stuck on Running.
                        cause == null || cause is CancellationException -> ImportState.Cancelled
                        else -> ImportState.Failed(messageOf(cause))
                    }
                }
                synchronized(lock) {
                    if (job === launched) {
                        job = null
                        tracker = null
                    }
                }
            }
        }
        return true
    }

    /**
     * Cancels the running import until its commit starts: its session is aborted, so nothing of it is
     * kept, and the state turns to [ImportPhase.STOPPING] at once. Ignored once it is committing
     * ([ImportProgress.cancellable] is then false); it ends Done (or Failed).
     */
    fun cancel() {
        val running = synchronized(lock) {
            val running = job ?: return
            val t = tracker
            if (t != null && !t.requestCancel()) return
            // Before its tracker exists the import has read nothing; the request reaches the
            // tracker as soon as it is made (see run), so committing() refuses to start.
            cancelRequested = true
            // F1: the job's cancel stops the sampler at once, so the Stopping state is published here;
            // otherwise the last sample, Cancel included, would stay on screen until the import unwinds.
            _state.update {
                if (it !is ImportState.Running) it
                else ImportState.Running(
                    t?.snapshot() ?: it.progress.copy(
                        phase = ImportPhase.STOPPING, fraction = null, timeLeftMs = null, cancellable = false,
                    )
                )
            }
            running
        }
        running.cancel()
    }

    /** Done, Failed or Cancelled back to Idle, once the screen has shown it; a running import is left alone. */
    fun acknowledge() {
        _state.update { if (it is ImportState.Running) it else ImportState.Idle }
    }

    @Suppress("TooGenericExceptionCaught") // Artifact analysis surfaces any IO/parse error to the user.
    private suspend fun run(uri: Uri, estimateBytes: Long?) = coroutineScope {
        val tracker = ImportProgressTracker(fileSize(uri), clock)
        synchronized(lock) {
            if (cancelRequested) tracker.requestCancel()
            this@ImportController.tracker = tracker
        }
        val sampler = launch {
            while (true) {
                // Only a running import is resampled: a late sample never overwrites its end.
                _state.update { if (it is ImportState.Running) ImportState.Running(tracker.snapshot()) else it }
                delay(SAMPLE_INTERVAL_MS)
            }
        }
        try {
            val analysis = orchestrator.analyzeArtifact(uri, tracker)
            _state.value = ImportState.Done(analysis, estimateBytes)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            _state.value = ImportState.Failed(messageOf(e))
        } finally {
            sampler.cancel()
        }
    }

    companion object {
        /** How often the running import's progress is published (the screen updates at most 4 times a second). */
        const val SAMPLE_INTERVAL_MS = 250L

        const val MAX_ERROR_MESSAGE_LEN = 280

        /**
         * The error card's text. Capped to keep zip/IO exception messages (which often embed long
         * content:// URIs and stack-frame-like strings) from overflowing the card on small screens.
         */
        internal fun messageOf(e: Throwable): String {
            val raw = e.message ?: e::class.simpleName ?: "Unknown error"
            return if (raw.length > MAX_ERROR_MESSAGE_LEN) raw.take(MAX_ERROR_MESSAGE_LEN) + "…" else raw
        }
    }
}
