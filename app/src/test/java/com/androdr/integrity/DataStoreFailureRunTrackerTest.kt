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

class DataStoreFailureRunTrackerTest {

    @get:Rule val tmp = TemporaryFolder()

    private val dataStore by lazy {
        PreferenceDataStoreFactory.create(produceFile = { java.io.File(tmp.root, "s.preferences_pb") })
    }

    @Test
    fun `stores, reads and clears each run per feed under its own key`() = runBlocking {
        val tracker = DataStoreFailureRunTracker(dataStore)
        assertNull(tracker.since(FailureRun.INTEGRITY, "sigma_rules"))

        tracker.setSince(FailureRun.INTEGRITY, "sigma_rules", 42L)
        tracker.setSince(FailureRun.ANY, "sigma_rules", 7L)
        assertEquals(42L, tracker.since(FailureRun.INTEGRITY, "sigma_rules"))
        assertEquals(7L, tracker.since(FailureRun.ANY, "sigma_rules"))
        assertNull(tracker.since(FailureRun.INTEGRITY, "public_repo_ioc"))
        val prefs = dataStore.data.first()
        assertEquals(42L, prefs[longPreferencesKey("integrity_failure_since_sigma_rules")])
        assertEquals(7L, prefs[longPreferencesKey("critical_failure_since_sigma_rules")])
        assertEquals(
            mapOf("sigma_rules" to 42L),
            tracker.sinceFor(FailureRun.INTEGRITY, listOf("sigma_rules", "public_repo_ioc")),
        )

        tracker.setSince(FailureRun.INTEGRITY, "sigma_rules", null)
        assertNull(tracker.since(FailureRun.INTEGRITY, "sigma_rules"))
        assertEquals(7L, tracker.since(FailureRun.ANY, "sigma_rules"))
    }
}
