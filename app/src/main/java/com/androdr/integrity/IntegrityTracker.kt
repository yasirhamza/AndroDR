package com.androdr.integrity

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import kotlinx.coroutines.flow.first

/**
 * When each critical feed's current run of integrity failures ([IntegrityStatus.ESCALATING_CODES])
 * began (wall-clock ms), so [IntegrityStatus] can tell the few-minute post-publish CDN skew from a
 * persistent failure. Maintained by FeedHealthRecorder alongside its feed_health write.
 */
interface IntegrityTracker {
    /** Start of [feedId]'s current integrity-failure run, or null when there is none (or it is unknown). */
    suspend fun since(feedId: String): Long?

    /** Sets (non-null) or clears (null) [feedId]'s run start. */
    suspend fun setSince(feedId: String, since: Long?)

    /** The recorded starts for [feedIds], omitting feeds with none. */
    suspend fun sinceFor(feedIds: Collection<String>): Map<String, Long> =
        feedIds.mapNotNull { id -> since(id)?.let { id to it } }.toMap()
}

/**
 * [IntegrityTracker] in the androdr_settings DataStore, key `integrity_failure_since_<feedId>`.
 * (Unreleased builds used `integrity_mismatch_since_<feedId>`; a start lost to the rename only delays
 * an alarm, the safe direction.)
 */
class DataStoreIntegrityTracker(private val dataStore: DataStore<Preferences>) : IntegrityTracker {
    override suspend fun since(feedId: String): Long? = dataStore.data.first()[key(feedId)]

    override suspend fun setSince(feedId: String, since: Long?) {
        dataStore.edit { prefs -> if (since == null) prefs.remove(key(feedId)) else prefs[key(feedId)] = since }
    }

    private fun key(feedId: String) = longPreferencesKey("integrity_failure_since_$feedId")
}
