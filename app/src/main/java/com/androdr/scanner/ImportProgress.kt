package com.androdr.scanner

import kotlinx.coroutines.CancellationException

/** Smallest fraction done before a time-left estimate is shown. */
const val TIME_LEFT_MIN_FRACTION = 0.05f

/** Least time spent before a time-left estimate is shown. */
const val TIME_LEFT_MIN_ELAPSED_MS = 15_000L

/** Trailing window the byte rate is measured over. */
const val TIME_LEFT_WINDOW_MS = 30_000L

private const val SAMPLE_INTERVAL_MS = 1_000L

enum class ImportPhase { READING, FINISHING }

data class ImportProgress(
    val phase: ImportPhase,
    val bytesRead: Long,
    val totalBytes: Long?,
    val records: Long,
    val elapsedMs: Long,
    val fraction: Float?,
    val timeLeftMs: Long?,
)

/**
 * Pure progress bookkeeping for an artifact import. [onBytes]/[onRecord] come from the
 * import's worker thread, [snapshot] from a sampler; all state is guarded by one lock.
 * Elapsed time runs from construction. The time-left value is recomputed from samples
 * taken at most once a second and held in between.
 *
 * Cancelling is accepted only while reading ([requestCancel]): the finishing write is never cut,
 * so a cancelled import ends wholly aborted and a finishing one wholly saved.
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

    /**
     * The read is over; the import's finishing write follows. Throws [CancellationException] instead
     * when a cancel was accepted, so a cancelled import never starts its finishing write.
     */
    fun finishing() {
        synchronized(lock) {
            if (cancelRequested) throw CancellationException("import cancelled before finishing")
            phase = ImportPhase.FINISHING
        }
    }

    /**
     * Asks to cancel the import: true (accepted) while reading, false once finishing has begun. A
     * cancel that landed after the finishing write committed would abort a saved import, removing
     * its scan but not its alerts, so finishing runs to the end.
     */
    fun requestCancel(): Boolean = synchronized(lock) {
        if (phase == ImportPhase.FINISHING) return false
        cancelRequested = true
        true
    }

    fun snapshot(): ImportProgress = synchronized(lock) {
        val now = clock()
        sampleIfDue(now)
        val elapsed = now - startMs
        val reading = phase == ImportPhase.READING
        var fraction: Float? = null
        if (reading && total != null) {
            maxFraction = maxOf(maxFraction, minOf(1f, bytes.toFloat() / total))
            fraction = maxFraction
        }
        val gated = fraction != null && fraction >= TIME_LEFT_MIN_FRACTION &&
            elapsed >= TIME_LEFT_MIN_ELAPSED_MS
        ImportProgress(phase, bytes, total, records, elapsed, fraction, if (gated) timeLeft else null)
    }

    /** Caller holds [lock]. Records a sample and refreshes [timeLeft] at most once a second. */
    private fun sampleIfDue(now: Long) {
        if (now - samples.last().timeMs < SAMPLE_INTERVAL_MS) return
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
