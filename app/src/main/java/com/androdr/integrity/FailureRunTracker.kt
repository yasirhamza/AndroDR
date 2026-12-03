package com.androdr.integrity

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import kotlinx.coroutines.flow.first

/** The failure runs tracked for each critical feed. */
enum class FailureRun(internal val keyPrefix: String) {
    /** Consecutive integrity-class failures ([IntegrityStatus.INTEGRITY_CODES]), whatever the code. */
    INTEGRITY("integrity_failure_since_"),

    /** Consecutive failures of any kind since the last success. */
    ANY("critical_failure_since_"),
}

/**
 * When each critical feed's current [FailureRun]s began (wall-clock ms). FeedHealthRecorder keeps
 * them in step with its feed_health write; [IntegrityStatus] turns them into the durations
 * DeviceAuditor emits.
 */
interface FailureRunTracker {
    /** Start of [feedId]'s current [run], or null when there is none (or it is unknown). */
    suspend fun since(run: FailureRun, feedId: String): Long?

    /** Sets (non-null) or clears (null) the start of [feedId]'s [run]. */
    suspend fun setSince(run: FailureRun, feedId: String, since: Long?)

    /** The recorded [run] starts for [feedIds], omitting feeds with none. */
    suspend fun sinceFor(run: FailureRun, feedIds: Collection<String>): Map<String, Long> =
        feedIds.mapNotNull { id -> since(run, id)?.let { id to it } }.toMap()
}

/** [FailureRunTracker] in the androdr_settings DataStore, key `<run.keyPrefix><feedId>`. */
class DataStoreFailureRunTracker(private val dataStore: DataStore<Preferences>) : FailureRunTracker {
    override suspend fun since(run: FailureRun, feedId: String): Long? = dataStore.data.first()[key(run, feedId)]

    override suspend fun setSince(run: FailureRun, feedId: String, since: Long?) {
        dataStore.edit { prefs ->
            if (since == null) prefs.remove(key(run, feedId)) else prefs[key(run, feedId)] = since
        }
    }

    private fun key(run: FailureRun, feedId: String) = longPreferencesKey("${run.keyPrefix}$feedId")
}
