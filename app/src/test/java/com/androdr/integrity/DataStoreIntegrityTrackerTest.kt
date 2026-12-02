package com.androdr.integrity

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.longPreferencesKey
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DataStoreIntegrityTrackerTest {

    @get:Rule val tmp = TemporaryFolder()

    private val dataStore by lazy {
        PreferenceDataStoreFactory.create(produceFile = { java.io.File(tmp.root, "s.preferences_pb") })
    }

    @Test
    fun `stores, reads and clears per feed under the integrity_failure_since key`() = runBlocking {
        val tracker = DataStoreIntegrityTracker(dataStore)
        assertNull(tracker.since("sigma_rules"))

        tracker.setSince("sigma_rules", 42L)
        assertEquals(42L, tracker.since("sigma_rules"))
        assertNull(tracker.since("public_repo_ioc"))
        assertEquals(42L, dataStore.data.first()[longPreferencesKey("integrity_failure_since_sigma_rules")])
        assertEquals(mapOf("sigma_rules" to 42L), tracker.sinceFor(listOf("sigma_rules", "public_repo_ioc")))

        tracker.setSince("sigma_rules", null)
        assertNull(tracker.since("sigma_rules"))
    }
}
