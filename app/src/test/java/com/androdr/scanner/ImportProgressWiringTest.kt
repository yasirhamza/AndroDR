package com.androdr.scanner

import android.net.Uri
import io.mockk.coEvery
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.unmockkObject
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * #490: [ScanOrchestrator.analyzeArtifact] threads an [ImportProgressTracker] to the analyzer that
 * runs. Bytes are the compressed file bytes of one read of the file (never the sniff, never a
 * re-read). A bug report turns FINISHING once its analyzer returns, before enrichment, rule
 * evaluation and the append; an intrusion log (rules run per chunk while reading) just before
 * session.finish().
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
        assertFalse("the commit started, so cancel is closed", p.cancellable)
        assertEquals(50L, p.records)
        assertTrue("compressed bytes, one read: ${p.bytesRead} of ${zip.size}", p.bytesRead in 1..zip.size.toLong())
    }

    @Test
    fun `a bug report import counts one read of the file and finishes once the analyzer returns`() = runBlocking {
        val zip = BugReportFixtures.zipBytes()
        val tracker = ImportProgressTracker(zip.size.toLong(), clock = { 0L })
        var phaseAtEnrichment: ImportPhase? = null
        var cancellableAtEnrichment: Boolean? = null
        mockkObject(ImportArchive)
        try {
            coEvery { ImportArchive.type(any(), any()) } returns ArtifactType.BUG_REPORT
            OrchestratorFixture(engine = IntrusionLogZips.engine(), bugReportAnalyzer = BugReportFixtures.analyzer(zip))
                .use { f ->
                    // Enrichment runs after the analyzer and before rule evaluation and the append:
                    // the read is over by then, so the phase must already be FINISHING.
                    coEvery { f.appScanner.collectTelemetry() } answers {
                        phaseAtEnrichment = tracker.snapshot().phase
                        cancellableAtEnrichment = tracker.snapshot().cancellable
                        emptyList()
                    }
                    f.orchestrator.analyzeArtifact(uri, tracker)
                }
        } finally {
            unmockkObject(ImportArchive)
        }
        val p = tracker.snapshot()
        assertEquals("finishing starts when the analyzer returns, before rules run", ImportPhase.FINISHING,
            phaseAtEnrichment)
        assertEquals(ImportPhase.FINISHING, p.phase)
        assertEquals("finishing before the commit can still be cancelled", true, cancellableAtEnrichment)
        assertFalse("the commit started, so cancel is closed", p.cancellable)
        // The analyzer opens the file more than once (a device-identity pre-pass, then the section
        // pass); counting every pass would overshoot the file size and pin the bar at 100 %.
        assertTrue("compressed bytes, one read: ${p.bytesRead} of ${zip.size}", p.bytesRead in 1..zip.size.toLong())
        assertEquals("no per-record hook on the bug-report path", 0L, p.records)
    }
}
