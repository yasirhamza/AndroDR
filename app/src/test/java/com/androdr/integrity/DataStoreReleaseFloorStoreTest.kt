package com.androdr.integrity

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.longPreferencesKey
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** The rollback floor is the persisted half of the rollback boundary: it must only ever rise. */
class DataStoreReleaseFloorStoreTest {

    @get:Rule val tmp = TemporaryFolder()

    private val file by lazy { File(tmp.root, "s.preferences_pb") }

    /** A store on [file] in its own scope, so a test can close it and reopen the same file. */
    private class Opened(file: File) {
        val job = SupervisorJob()
        val dataStore = PreferenceDataStoreFactory.create(
            scope = CoroutineScope(Dispatchers.IO + job),
            produceFile = { file },
        )
        val store = DataStoreReleaseFloorStore(dataStore)
    }

    @Test
    fun `defaults to zero`() = runBlocking {
        val opened = Opened(file)
        assertEquals(0L, opened.store.get())
        opened.job.cancelAndJoin()
    }

    @Test
    fun `raiseTo raises, and a lower or equal version never lowers it`() = runBlocking {
        val opened = Opened(file)
        opened.store.raiseTo(100L)
        assertEquals(100L, opened.store.get())

        opened.store.raiseTo(99L)
        assertEquals("a lower version is ignored", 100L, opened.store.get())

        opened.store.raiseTo(100L)
        assertEquals("an equal version is ignored", 100L, opened.store.get())

        opened.store.raiseTo(101L)
        assertEquals(101L, opened.store.get())
        opened.job.cancelAndJoin()
    }

    @Test
    fun `the floor survives a fresh store on the same file, under the intel_release_floor key`() = runBlocking {
        val first = Opened(file)
        first.store.raiseTo(1_796_229_018L)
        first.job.cancelAndJoin()

        val second = Opened(file)
        assertEquals(1_796_229_018L, second.store.get())
        assertEquals(1_796_229_018L, second.dataStore.data.first()[longPreferencesKey("intel_release_floor")])
        second.store.raiseTo(5L)
        assertEquals(1_796_229_018L, second.store.get())
        second.job.cancelAndJoin()
    }
}
