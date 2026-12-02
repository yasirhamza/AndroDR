package com.androdr.integrity

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import kotlinx.coroutines.flow.first

/**
 * When each critical feed's current run of `release_mismatch` began (wall-clock ms), so
 * [IntegrityStatus] can tell the few-minute post-publish window from a persistent mismatch.
 * Maintained by FeedHealthRecorder alongside its feed_health write.
 */
interface MismatchTracker {
    /** Start of [feedId]'s current mismatch run, or null when it is not mismatched (or unknown). */
    suspend fun since(feedId: String): Long?

    /** Sets (non-null) or clears (null) [feedId]'s mismatch start. */
    suspend fun setSince(feedId: String, since: Long?)

    /** The recorded starts for [feedIds], omitting feeds with none. */
    suspend fun sinceFor(feedIds: Collection<String>): Map<String, Long> =
        feedIds.mapNotNull { id -> since(id)?.let { id to it } }.toMap()
}

/** [MismatchTracker] in the androdr_settings DataStore, key `integrity_mismatch_since_<feedId>`. */
class DataStoreMismatchTracker(private val dataStore: DataStore<Preferences>) : MismatchTracker {
    override suspend fun since(feedId: String): Long? = dataStore.data.first()[key(feedId)]

    override suspend fun setSince(feedId: String, since: Long?) {
        dataStore.edit { prefs -> if (since == null) prefs.remove(key(feedId)) else prefs[key(feedId)] = since }
    }

    private fun key(feedId: String) = longPreferencesKey("integrity_mismatch_since_$feedId")
}
