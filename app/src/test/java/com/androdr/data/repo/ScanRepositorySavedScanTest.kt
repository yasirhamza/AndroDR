package com.androdr.data.repo

import com.androdr.data.model.ScanResult
import com.androdr.data.store.StoreFixture
import io.mockk.mockk
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** #490 F3: the import screen reads its scan back by id, so a History delete reaches it. */
@RunWith(RobolectricTestRunner::class)
class ScanRepositorySavedScanTest {
    private val f = StoreFixture()
    private val repo = ScanRepository(f.db.scanResultDao(), f.db.dnsEventDao(), f.db.forensicTimelineEventDao(),
        mockk(relaxed = true), mockk(relaxed = true), ScanLock(), f.db)

    @After fun tearDown() = f.close()

    @Test
    fun `a saved scan is read back and turns null once deleted`() = runBlocking {
        val scan = ScanResult(id = 7L, timestamp = 7L, bugReportFindings = emptyList(), riskySideloadCount = 0,
            knownMalwareCount = 0)
        f.db.scanResultDao().insert(scan)
        assertEquals(7L, repo.savedScan(7L).first()?.id)

        // One collection: it sees the scan, the scan is deleted, and the same flow turns null.
        var sawScan = false
        withTimeout(WAIT_MS) {
            repo.savedScan(7L).first { s ->
                if (s != null) {
                    sawScan = true
                    f.db.scanResultDao().deleteById(7L)
                }
                s == null
            }
        }
        assertEquals("the scan was read before the delete", true, sawScan)
        assertNull("an unknown id is not a saved scan", repo.savedScan(8L).first())
    }

    private companion object {
        const val WAIT_MS = 10_000L
    }
}
