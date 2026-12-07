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
    return res.getString(
        R.string.import_time_left_hours,
        (minutes / MINUTES_PER_HOUR).toInt(),
        (minutes % MINUTES_PER_HOUR).toInt(),
    )
}
