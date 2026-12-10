package com.androdr.ui.bugreport

import android.content.res.Resources
import com.androdr.R
import java.text.NumberFormat
import java.util.Locale

private const val MS_PER_SECOND = 1_000L
private const val SECONDS_PER_MINUTE = 60L
private const val MINUTES_PER_HOUR = 60L
private const val MS_PER_MINUTE = MS_PER_SECOND * SECONDS_PER_MINUTE
private const val SECONDS_PER_HOUR = SECONDS_PER_MINUTE * MINUTES_PER_HOUR

/** Elapsed time as m:ss under an hour, h:mm:ss from an hour on. */
internal fun formatElapsed(ms: Long): String {
    val total = maxOf(0L, ms) / MS_PER_SECOND
    val h = total / SECONDS_PER_HOUR
    val m = (total % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE
    val s = total % SECONDS_PER_MINUTE
    return if (h > 0) "%d:%02d:%02d".format(Locale.ROOT, h, m, s) else "%d:%02d".format(Locale.ROOT, m, s)
}

/** Record count with the locale's digit grouping. */
internal fun formatRecords(records: Long, locale: Locale): String =
    NumberFormat.getIntegerInstance(locale).format(records)

/** Human text for a time-left estimate; minutes round up, an hour or more adds the remainder. */
internal fun timeLeftText(res: Resources, ms: Long): String {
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
internal fun countsText(res: Resources, records: Long, elapsedMs: Long, locale: Locale): String {
    val elapsed = formatElapsed(elapsedMs)
    if (records <= 0L) return res.getString(R.string.import_progress_elapsed, elapsed)
    val quantity = records.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    return res.getQuantityString(R.plurals.import_progress_counts, quantity, formatRecords(records, locale), elapsed)
}
