package com.androdr.scanner

import android.content.Context
import android.net.Uri
import android.os.CancellationSignal
import android.os.SystemClock
import android.util.Log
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
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import javax.inject.Inject
import javax.inject.Singleton

/** Where the artifact import is: none yet, running with its progress, or how the last one ended. */
sealed interface ImportState {
    data object Idle : ImportState
    data class Running(val progress: ImportProgress) : ImportState

    /**
     * The import was saved as scan [scanId] (null when no writer session produced a scan). Only the
     * small summary the screen shows is kept: the [card], which [artifact] was read and, for an
     * intrusion log, its [intrusionStats]; never the analysis itself (its telemetry bundle), which
     * would stay in memory for the life of the process. The screen reads the scan back from the store
     * by its id, so a scan deleted since is gone (#490 F3).
     */
    data class Done(
        val scanId: Long?,
        val card: ImportCard?,
        val artifact: ArtifactType,
        val intrusionStats: IntrusionLogStats? = null,
    ) : ImportState

    /** The import failed and saved nothing; [previous] is the last saved import, which stays. */
    data class Failed(val message: String, val previous: Done? = null) : ImportState

    /** The import was cancelled and saved nothing; [previous] is the last saved import, which stays. */
    data class Cancelled(val previous: Done? = null) : ImportState
}

/** The last saved import this state shows: a Done, or the one a cancelled or failed import left standing. */
val ImportState.lastDone: ImportState.Done?
    get() = when (this) {
        is ImportState.Done -> this
        is ImportState.Cancelled -> previous
        is ImportState.Failed -> previous
        ImportState.Idle, is ImportState.Running -> null
    }

/**
 * #490: owns the artifact-import job on the application scope, so leaving the import screen never
 * cancels it; a screen observes [state]. One import runs at a time. While it runs, its progress is
 * sampled into [state] every [SAMPLE_INTERVAL_MS]; it ends Done, Failed (with the failure's
 * message) or Cancelled ([cancel], or the process scope ending). A cancel is accepted until the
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
    @VisibleForTesting internal var fileSize: suspend (Uri, CancellationSignal) -> Long? =
        { uri, signal -> ImportArchive.fileSize(context, uri, signal) }

    private val lock = Any()
    private var job: Job? = null
    private var tracker: ImportProgressTracker? = null
    private var cancelRequested = false

    private val _state = MutableStateFlow<ImportState>(ImportState.Idle)
    val state: StateFlow<ImportState> = _state.asStateFlow()

    /**
     * Starts importing [uri] on the application scope; false (and nothing launched) while an import
     * runs. [estimateBytes] is the storage preflight's estimate, carried to [ImportState.Done]'s card.
     */
    fun start(uri: Uri, estimateBytes: Long? = null): Boolean {
        synchronized(lock) {
            if (job != null) return false
            tracker = null
            cancelRequested = false
            // A cancelled or failed import saves nothing, so the last saved import stays (F3).
            val previous = _state.value.lastDone
            _state.value = ImportState.Running(
                ImportProgress(ImportPhase.READING, 0L, null, 0L, 0L, null, null, cancellable = true)
            )
            val launched = scope.launch { run(uri, estimateBytes, previous) }
            job = launched
            // Runs even when the job is cancelled before it starts, so the controller is always freed.
            launched.invokeOnCompletion { cause ->
                _state.update {
                    when {
                        it !is ImportState.Running -> it
                        // A job that ends normally has already set Done or Failed in run(), so Running with
                        // no cause cannot happen; were it to, Cancelled (the job is gone) beats a screen
                        // stuck on Running.
                        cause == null || cause is CancellationException -> ImportState.Cancelled(previous)
                        else -> ImportState.Failed(messageOf(cause), previous)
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

    @Suppress("TooGenericExceptionCaught") // Artifact analysis surfaces any IO/parse error to the user.
    private suspend fun run(uri: Uri, estimateBytes: Long?, previous: ImportState.Done?) = coroutineScope {
        val tracker = ImportProgressTracker(sizeWithin(uri), clock)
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
            _state.value = doneOf(analysis, estimateBytes)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            _state.value = ImportState.Failed(messageOf(e), previous)
        } finally {
            sampler.cancel()
        }
    }

    /**
     * F4: the picked file's size, or null when unknown or not known within [FILE_SIZE_TIMEOUT_MS]. A
     * hostile provider can hold the query forever, and a binder call ignores Thread.interrupt, so the
     * lookup runs as its own coroutine on the controller's (IO) scope that this import only awaits:
     * on timeout (or a cancel) the import goes on without it, the provider is told to stop through the
     * CancellationSignal, and the lookup is abandoned to finish or not.
     */
    @Suppress("TooGenericExceptionCaught", "SwallowedException") // a failed size lookup is an unknown size
    private suspend fun sizeWithin(uri: Uri): Long? {
        val signal = CancellationSignal()
        val lookup = scope.async {
            try {
                fileSize(uri, signal)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // The class only: a provider's message can carry the file's URI.
                Log.w(TAG, "file size unknown: ${e.javaClass.simpleName}")
                null
            }
        }
        return try {
            withTimeoutOrNull(FILE_SIZE_TIMEOUT_MS) { lookup.await() }
        } finally {
            if (!lookup.isCompleted) {
                signal.cancel()
                lookup.cancel()
            }
        }
    }

    companion object {
        private const val TAG = "ImportController"

        /** The small summary of a saved import; [estimateBytes] (the preflight's) reaches its card. */
        internal fun doneOf(analysis: ScanOrchestrator.ArtifactAnalysis, estimateBytes: Long?): ImportState.Done =
            when (analysis) {
                is ScanOrchestrator.ArtifactAnalysis.BugReport -> analysis.result.let { r ->
                    ImportState.Done(
                        r.write?.scan?.id,
                        ImportCard.from(r.write, truncated = false, boundTrips = r.boundTrips,
                            estimateBytes = estimateBytes, notes = r.importNotes),
                        ArtifactType.BUG_REPORT,
                    )
                }
                is ScanOrchestrator.ArtifactAnalysis.IntrusionLog -> analysis.result.let { r ->
                    ImportState.Done(
                        r.write?.scan?.id,
                        ImportCard.from(r.write, r.stats.truncated, emptyList(), estimateBytes),
                        ArtifactType.INTRUSION_LOG,
                        r.stats,
                    )
                }
            }

        /** How often the running import's progress is published (the screen updates at most 4 times a second). */
        const val SAMPLE_INTERVAL_MS = 250L

        /** How long the size lookup may take before the import goes on with an unknown total (F4). */
        const val FILE_SIZE_TIMEOUT_MS = 3_000L

        /**
         * The most of a failure's message that is kept: generous, so the screen decides how much it
         * shows, but bounded, since the state lives as long as the process.
         */
        const val MAX_KEPT_MESSAGE_LEN = 4_096

        /** A failure's message (its class name when it has none), bounded to [MAX_KEPT_MESSAGE_LEN]. */
        internal fun messageOf(e: Throwable): String =
            (e.message ?: e::class.simpleName ?: "Unknown error").take(MAX_KEPT_MESSAGE_LEN)
    }
}
