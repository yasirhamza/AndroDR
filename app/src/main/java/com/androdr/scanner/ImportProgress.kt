package com.androdr.scanner

import kotlinx.coroutines.CancellationException

/** Smallest fraction done before a time-left estimate is shown. */
const val TIME_LEFT_MIN_FRACTION = 0.05f

/** Least time spent before a time-left estimate is shown. */
const val TIME_LEFT_MIN_ELAPSED_MS = 15_000L

/** Trailing window the byte rate is measured over. */
const val TIME_LEFT_WINDOW_MS = 30_000L

private const val RATE_SAMPLE_INTERVAL_MS = 1_000L

/** READING the file, FINISHING it (evaluation and commit), or STOPPING after an accepted cancel (#490 F1). */
enum class ImportPhase { READING, FINISHING, STOPPING }

data class ImportProgress(
    val phase: ImportPhase,
    val bytesRead: Long,
    val totalBytes: Long?,
    val records: Long,
    val elapsedMs: Long,
    val fraction: Float?,
    val timeLeftMs: Long?,
    /** True until the import's commit starts or a cancel is accepted; the screen offers Cancel only then. */
    val cancellable: Boolean,
)

/**
 * Pure progress bookkeeping for an artifact import. [onBytes]/[onRecord] come from the
 * import's worker thread, [snapshot] from a sampler; all state is guarded by one lock.
 * Elapsed time runs from construction. The time-left value is recomputed from samples
 * taken at most once a second and held in between.
 *
 * A cancel is accepted until the import's commit starts ([requestCancel], [committing]): the commit is
 * never cut, so a cancelled import ends wholly aborted and a committing one wholly saved.
 */
class ImportProgressTracker(totalBytes: Long?, private val clock: () -> Long) {
    private val total: Long? = totalBytes?.takeIf { it > 0 }
    private val startMs = clock()
    private val lock = Any()

    private var bytes = 0L
    private var records = 0L
    private var phase = ImportPhase.READING
    private var maxFraction = 0f
    private var timeLeft: Long? = null
    private var cancelRequested = false
    private var committed = false
    private var totalUnreliable = false

    private class Sample(val timeMs: Long, val bytes: Long)

    private val samples = ArrayDeque<Sample>().apply { addLast(Sample(startMs, 0L)) }

    fun onBytes(n: Long) {
        if (n <= 0) return
        synchronized(lock) {
            bytes += n
            sampleIfDue(clock())
        }
    }

    fun onRecord() {
        synchronized(lock) { records++ }
    }

    /** The read is over: the screen's phase turns to Finishing. Cancel stays open until [committing]. */
    fun finishing() {
        synchronized(lock) { if (phase == ImportPhase.READING) phase = ImportPhase.FINISHING }
    }

    /**
     * Called right before the import's commit (`session.finish()`): from here a cancel is refused. Throws
     * [CancellationException] instead when a cancel was already accepted, so a cancelled import never
     * starts its commit.
     */
    fun committing() {
        synchronized(lock) {
            if (cancelRequested) throw CancellationException("import cancelled before its commit")
            committed = true
        }
    }

    /**
     * Asks to cancel the import: true (accepted) until [committing], false after it. A cancel that
     * landed after the commit would abort a saved import, removing its scan but not its alerts, so
     * the commit runs to the end. An accepted cancel turns the phase to [ImportPhase.STOPPING].
     */
    fun requestCancel(): Boolean = synchronized(lock) {
        if (committed) return false
        cancelRequested = true
        phase = ImportPhase.STOPPING
        true
    }

    fun snapshot(): ImportProgress = synchronized(lock) {
        val now = clock()
        sampleIfDue(now)
        val elapsed = now - startMs
        val reading = phase == ImportPhase.READING
        // F5: more bytes than the reported total means the total is wrong; from then on this import's
        // bar is indeterminate (never a smaller number) and no time left is estimated.
        if (total != null && bytes > total) totalUnreliable = true
        var fraction: Float? = null
        if (reading && total != null && !totalUnreliable) {
            maxFraction = maxOf(maxFraction, minOf(1f, bytes.toFloat() / total))
            fraction = maxFraction
        }
        val gated = fraction != null && fraction >= TIME_LEFT_MIN_FRACTION &&
            elapsed >= TIME_LEFT_MIN_ELAPSED_MS
        ImportProgress(
            phase, bytes, total, records, elapsed, fraction, if (gated) timeLeft else null,
            cancellable = !committed && !cancelRequested,
        )
    }

    /** Caller holds [lock]. Records a sample and refreshes [timeLeft] at most once a second. */
    private fun sampleIfDue(now: Long) {
        if (now - samples.last().timeMs < RATE_SAMPLE_INTERVAL_MS) return
        samples.addLast(Sample(now, bytes))
        // Keep samples inside the window plus the newest one older than it, so the span is covered.
        while (samples.size > 1 && samples[1].timeMs <= now - TIME_LEFT_WINDOW_MS) samples.removeFirst()
        val oldest = samples.first()
        val dt = now - oldest.timeMs
        val rate = if (dt > 0) (bytes - oldest.bytes).toDouble() / dt else 0.0
        timeLeft = if (total != null && rate > 0.0) {
            (maxOf(0L, total - bytes) / rate).toLong()
        } else {
            null
        }
    }
}
