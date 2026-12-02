package com.androdr.integrity

import com.androdr.data.model.FeedHealth
import com.androdr.ioc.FeedHealthRecorder

/**
 * Decides when the signed-release failures recorded in feed_health amount to a security alarm
 * rather than an outage (spec 5.6). Only the [FeedHealthRecorder.CRITICAL_FEEDS] rows carry
 * integrity reasons.
 *
 * - A security-class reason (`signature_invalid`, `rollback_refused`) alarms on first occurrence.
 * - `release_mismatch` is normal for a few minutes after every legitimate publish (files cached
 *   separately), so it alarms only once the current mismatch run has lasted
 *   [MISMATCH_ESCALATE_MS] of wall-clock time, measured from its start in [MismatchTracker].
 *   Wall-clock time, not a failure count: manual refreshes minutes apart, or an outage followed
 *   by one mismatch, must not escalate.
 * - `release_unreachable` never alarms here; it is ordinary staleness.
 */
object IntegrityStatus {
    const val MISMATCH_ESCALATE_MS = 60 * 60 * 1000L

    /**
     * [mismatchSince] maps feed id to the start of its current mismatch run (see
     * [MismatchTracker.sinceFor]); a feed missing from it never escalates on mismatch.
     */
    fun isSecurityFailure(rows: List<FeedHealth>, mismatchSince: Map<String, Long>, now: Long): Boolean = rows
        .filter { it.feedId in FeedHealthRecorder.CRITICAL_FEEDS }
        .any { row ->
            val reason = IntegrityReason.entries.firstOrNull { it.code == row.lastError }
            when {
                reason == null -> false
                reason.securityClass -> true
                reason == IntegrityReason.RELEASE_MISMATCH -> {
                    val since = mismatchSince[row.feedId]
                    since != null && now - since >= MISMATCH_ESCALATE_MS
                }
                else -> false
            }
        }
}
