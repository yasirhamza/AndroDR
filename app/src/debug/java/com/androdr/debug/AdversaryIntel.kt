package com.androdr.debug

import com.androdr.data.model.FeedHealth
import com.androdr.ioc.FeedHealthRecorder

/**
 * Debug builds only: the intel refresh the adversary harness's signed-release scenarios run
 * (`test-adversary/run.sh`, `source: intel_release`, #238). [ScanBroadcastReceiver] runs the real
 * IntelRefresher on [ACTION_REFRESH_INTEL] (so feed_health is recorded exactly as on a phone) and
 * writes [FILE_NAME] with these lines; run.sh asserts on them together with the scan report, which
 * does not show feed health or the remote rule count.
 */
internal object AdversaryIntel {
    const val ACTION_REFRESH_INTEL = "com.androdr.ACTION_REFRESH_INTEL"
    const val FILE_NAME = "androdr_last_intel.txt"

    /**
     * Whether [ScanBroadcastReceiver] keeps the broadcast open (goAsync) until [action]'s work ends.
     * Not for the intel refresh: a full refresh takes over 60 s on a slow phone (SM-F916B), and a
     * broadcast held that long is an ANR that kills the app mid-refresh. The refresh runs after the
     * broadcast is released; run.sh keeps the app in the foreground so the process stays alive, and
     * waits for [FILE_NAME], which is written last.
     */
    fun holdsBroadcast(action: String?): Boolean = action != ACTION_REFRESH_INTEL

    /** The status lines for one refresh: its remote rule count, then each critical feed's health row. */
    fun statusLines(sigmaRemoteRules: Int, rows: List<FeedHealth>): List<String> {
        val byId = rows.associateBy { it.feedId }
        return listOf("intel refresh: sigma_remote_rules=$sigmaRemoteRules") +
            FeedHealthRecorder.CRITICAL_FEEDS.sorted().map { id ->
                val row = byId[id]
                val error = when {
                    row == null -> "no_row"
                    row.lastError == null -> "none"
                    else -> row.lastError
                }
                "feed_health $id: last_error=$error"
            }
    }
}
