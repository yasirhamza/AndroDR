package com.androdr.integrity

import com.androdr.data.model.FeedHealth
import com.androdr.ioc.FeedHealthRecorder

/**
 * Turns the critical feeds' feed_health rows and [FailureRun] starts into the two facts
 * DeviceAuditor emits (spec 5.6). Facts only: how long counts as an alarm is androdr-114's call,
 * not this object's.
 *
 * Each duration is the row's `lastAttemptAt` (the latest refresh that still failed) minus the run
 * start: how long the failure has been re-observed, not how old it is by the audit's clock. A single
 * failure left in the row therefore stays short however late the next audit comes.
 */
object IntegrityStatus {

    /** The integrity-class reasons; FeedHealthRecorder runs [FailureRun.INTEGRITY] on these. */
    val INTEGRITY_CODES: Set<String> = setOf(
        IntegrityReason.SIGNATURE_INVALID,
        IntegrityReason.ROLLBACK_REFUSED,
        IntegrityReason.RELEASE_MISMATCH,
    ).mapTo(HashSet()) { it.code }

    /**
     * [integrityFailureMs]: the longest re-observed integrity-class failure run over the critical
     * feeds, 0 when none is current. [criticalFailureMs]: the same for failures of any kind.
     */
    data class Facts(val integrityFailureMs: Long = 0L, val criticalFailureMs: Long = 0L)

    fun facts(rows: List<FeedHealth>, integritySince: Map<String, Long>, failureSince: Map<String, Long>): Facts {
        val critical = rows.filter { it.feedId in FeedHealthRecorder.CRITICAL_FEEDS }
        return Facts(
            integrityFailureMs = longestRun(critical.filter { it.lastError in INTEGRITY_CODES }, integritySince),
            criticalFailureMs = longestRun(critical.filter { it.lastError != null }, failureSince),
        )
    }

    private fun longestRun(failing: List<FeedHealth>, since: Map<String, Long>): Long =
        failing.maxOfOrNull { row -> since[row.feedId]?.let { (row.lastAttemptAt - it).coerceAtLeast(0L) } ?: 0L }
            ?: 0L
}
