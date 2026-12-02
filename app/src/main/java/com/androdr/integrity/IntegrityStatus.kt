package com.androdr.integrity

import com.androdr.data.model.FeedHealth
import com.androdr.ioc.FeedHealthRecorder

/**
 * Decides when the signed-release failures recorded in feed_health amount to a security alarm
 * rather than an outage (spec 5.6). Only the [FeedHealthRecorder.CRITICAL_FEEDS] rows carry
 * integrity reasons. Refusal itself is always immediate (fail closed); only the alarm waits.
 *
 * Every reason in [ESCALATING_CODES] alarms only once the failure has been re-observed at least
 * [INTEGRITY_ESCALATE_MS] after its run began: the row's `lastAttemptAt` (the latest refresh that
 * still failed) minus the run start in [IntegrityTracker]. Not the audit's clock: a single failure
 * left in the row must not alarm just because the next audit comes hours later.
 * `raw.githubusercontent.com` caches each file separately for minutes after a publish, so a
 * legitimate publish can briefly serve a new `release.json` with the old `.sig`
 * (`signature_invalid`), an older signed index below a raised floor (`rollback_refused`), or a
 * manifest that differs from the signed index (`release_mismatch`). [IntegrityReason.securityClass]
 * stays as metadata but does not short-circuit the wait. `release_unreachable` never alarms here;
 * it is ordinary staleness.
 */
object IntegrityStatus {
    const val INTEGRITY_ESCALATE_MS = 60 * 60 * 1000L

    /** The reasons whose persistence raises the alarm; FeedHealthRecorder runs the clock on these. */
    val ESCALATING_CODES: Set<String> = setOf(
        IntegrityReason.SIGNATURE_INVALID,
        IntegrityReason.ROLLBACK_REFUSED,
        IntegrityReason.RELEASE_MISMATCH,
    ).mapTo(HashSet()) { it.code }

    /**
     * [failureSince] maps feed id to the start of its current integrity-failure run (see
     * [IntegrityTracker.sinceFor]); a feed missing from it never escalates.
     */
    fun isSecurityFailure(rows: List<FeedHealth>, failureSince: Map<String, Long>): Boolean = rows
        .filter { it.feedId in FeedHealthRecorder.CRITICAL_FEEDS && it.lastError in ESCALATING_CODES }
        .any { row ->
            val since = failureSince[row.feedId]
            since != null && row.lastAttemptAt - since >= INTEGRITY_ESCALATE_MS
        }
}
