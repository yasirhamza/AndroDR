package com.androdr.ui.bugreport

import android.content.res.Resources
import com.androdr.R

private const val MS_PER_MINUTE = 60_000L
private const val MINUTES_PER_HOUR = 60L

/** Human text for a time-left estimate; minutes round up, an hour or more adds the remainder. */
fun timeLeftText(res: Resources, ms: Long): String {
    if (ms < MS_PER_MINUTE) return res.getString(R.string.import_time_left_under_minute)
    val minutes = (ms + MS_PER_MINUTE - 1) / MS_PER_MINUTE
    if (minutes < MINUTES_PER_HOUR) {
        return res.getQuantityString(R.plurals.import_time_left_minutes, minutes.toInt(), minutes.toInt())
    }
    val hours = (minutes / MINUTES_PER_HOUR).toInt()
    val rest = (minutes % MINUTES_PER_HOUR).toInt()
    return if (rest == 0) res.getString(R.string.import_time_left_hours_round, hours)
    else res.getString(R.string.import_time_left_hours, hours, rest)
}

/**
 * The records-and-elapsed line of the progress card: a plural record count, or the elapsed time alone
 * while no record was counted (a bug report counts none, F6).
 */
fun countsText(res: Resources, records: Long, elapsedMs: Long, locale: java.util.Locale): String {
    val elapsed = formatElapsed(elapsedMs)
    if (records <= 0L) return res.getString(R.string.import_progress_elapsed, elapsed)
    val quantity = records.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    return res.getQuantityString(R.plurals.import_progress_counts, quantity, formatRecords(records, locale), elapsed)
}
