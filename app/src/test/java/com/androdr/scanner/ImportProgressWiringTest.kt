package com.androdr.scanner

import android.net.Uri
import io.mockk.coEvery
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.unmockkObject
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * #490: [ScanOrchestrator.analyzeArtifact] threads an [ImportProgressTracker] to the analyzer that
 * runs. Bytes are the compressed file bytes of one read of the file (never the sniff, never a
 * re-read), and the phase is FINISHING once the import is done.
 */
@RunWith(RobolectricTestRunner::class)
class ImportProgressWiringTest {
    private val uri = mockk<Uri>(relaxed = true)
    private val dns = """{"dns_event":{"event_id":0,"event_time":1787400345334,"package_name":"com.a",""" +
        """"hostname":"h1.example.com","ip_addresses":["/1.1.1.1"],"ip_addresses_count":1}}"""

    @Test
    fun `an intrusion log import reports its bytes and lines and ends finishing`() = runBlocking {
        val zip = IntrusionLogZips.zip("2026-08-22.txt" to List(50) { dns })
        val tracker = ImportProgressTracker(zip.size.toLong(), clock = { 0L })
        mockkObject(ImportArchive)
        try {
            coEvery { ImportArchive.type(any(), any()) } returns ArtifactType.INTRUSION_LOG
            IntrusionLogZips.fixture(IntrusionLogZips.engine()) { zip }.use { f ->
                f.orchestrator.analyzeArtifact(uri, tracker)
            }
        } finally {
            unmockkObject(ImportArchive)
        }
        val p = tracker.snapshot()
        assertEquals(ImportPhase.FINISHING, p.phase)
        assertEquals(50L, p.records)
        assertTrue("compressed bytes, one read: ${p.bytesRead} of ${zip.size}", p.bytesRead in 1..zip.size.toLong())
    }

    @Test
    fun `a bug report import reports the bytes of one read of the file and ends finishing`() = runBlocking {
        val zip = BugReportFixtures.zipBytes()
        val tracker = ImportProgressTracker(zip.size.toLong(), clock = { 0L })
        mockkObject(ImportArchive)
        try {
            coEvery { ImportArchive.type(any(), any()) } returns ArtifactType.BUG_REPORT
            OrchestratorFixture(engine = IntrusionLogZips.engine(), bugReportAnalyzer = BugReportFixtures.analyzer(zip))
                .use { f -> f.orchestrator.analyzeArtifact(uri, tracker) }
        } finally {
            unmockkObject(ImportArchive)
        }
        val p = tracker.snapshot()
        assertEquals(ImportPhase.FINISHING, p.phase)
        // The analyzer opens the file more than once (a device-identity pre-pass, then the section
        // pass); counting every pass would overshoot the file size and pin the bar at 100 %.
        assertTrue("compressed bytes, one read: ${p.bytesRead} of ${zip.size}", p.bytesRead in 1..zip.size.toLong())
        assertEquals("no per-record hook on the bug-report path", 0L, p.records)
    }
}
