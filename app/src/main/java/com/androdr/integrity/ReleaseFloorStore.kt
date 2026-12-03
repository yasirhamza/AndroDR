package com.androdr.integrity

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import kotlinx.coroutines.flow.first

/** Persisted highest release version accepted so far: the rollback floor. */
interface ReleaseFloorStore {
    /** The persisted floor, 0 when none has been recorded. */
    suspend fun get(): Long

    /** Raises the floor to [version]; never lowers it. */
    suspend fun raiseTo(version: Long)
}

class DataStoreReleaseFloorStore(private val dataStore: DataStore<Preferences>) : ReleaseFloorStore {
    override suspend fun get(): Long = dataStore.data.first()[KEY] ?: 0L

    override suspend fun raiseTo(version: Long) {
        dataStore.edit { prefs ->
            if (version > (prefs[KEY] ?: 0L)) prefs[KEY] = version
        }
    }

    private companion object {
        val KEY = longPreferencesKey("intel_release_floor")
    }
}
