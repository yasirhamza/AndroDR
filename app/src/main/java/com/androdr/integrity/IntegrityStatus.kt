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
 *   separately), so it alarms only once it has lasted [MISMATCH_ESCALATION_CYCLES] refreshes.
 * - `release_unreachable` never alarms here; it is ordinary staleness.
 */
object IntegrityStatus {
    const val MISMATCH_ESCALATION_CYCLES = 2

    fun isSecurityFailure(rows: List<FeedHealth>): Boolean = rows
        .filter { it.feedId in FeedHealthRecorder.CRITICAL_FEEDS }
        .any { row ->
            val reason = IntegrityReason.entries.firstOrNull { it.code == row.lastError }
            when {
                reason == null -> false
                reason.securityClass -> true
                reason == IntegrityReason.RELEASE_MISMATCH -> row.consecutiveFailures >= MISMATCH_ESCALATION_CYCLES
                else -> false
            }
        }
}
