package com.androdr.scanner

import android.net.Uri
import com.androdr.ioc.IndicatorResolver
import com.androdr.scanner.bugreport.GetpropParser
import com.androdr.scanner.bugreport.TombstoneParser
import com.androdr.scanner.bugreport.WakelockParser
import io.mockk.every
import io.mockk.mockk
import java.io.ByteArrayOutputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.util.Random
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * #490 F2: a cancel while a bug report is read takes effect at the next section, not once the whole
 * file has been read. Measured in bytes read after the cancel (deterministic), not in time.
 */
@RunWith(RobolectricTestRunner::class)
class BugReportCancellationTest {

    /** A dumpstate whose system properties come first (a short pre-pass), then [sections] noisy sections. */
    private fun bigReport(sections: Int): ByteArray {
        val rnd = Random(SEED)
        val text = buildString {
            appendLine("== dumpstate: 2026-03-28 10:15:30")
            appendLine("------ SYSTEM PROPERTIES ------")
            appendLine("[ro.product.manufacturer]: [Google]")
            for (i in 1..sections) {
                appendLine("------ SERVICE s$i ------")
                // Random hex barely compresses, so the zip is about as large as the text.
                repeat(LINES_PER_SECTION) { appendLine(java.lang.Long.toHexString(rnd.nextLong())) }
            }
        }
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            zip.putNextEntry(ZipEntry("dumpstate.txt"))
            zip.write(text.toByteArray())
            zip.closeEntry()
        }
        return out.toByteArray()
    }

    @Test
    fun `a cancel during the read ends it at the next section`() = runBlocking {
        val bytes = bigReport(SECTIONS)
        val opens = AtomicInteger()
        val afterCancel = AtomicLong(-1L)
        lateinit var job: Job
        val ctx = OrchestratorFixture.serving {
            val raw = bytes.inputStream()
            // The second open is the main pass (the first is the system-properties pre-pass).
            if (opens.incrementAndGet() != 2) raw else object : FilterInputStream(raw) {
                var read = 0L
                private fun counted(n: Int): Int {
                    if (n > 0) {
                        read += n
                        if (afterCancel.get() >= 0) afterCancel.addAndGet(n.toLong())
                        else if (read >= CANCEL_AT) { afterCancel.set(0L); job.cancel() }
                    }
                    return n
                }
                override fun read(): Int = super.read().also { if (it >= 0) counted(1) }
                override fun read(b: ByteArray, off: Int, len: Int): Int = counted(super.read(b, off, len))
            }
        }
        val resolver = mockk<IndicatorResolver>(relaxed = true)
        every { resolver.isKnownBadPackage(any()) } returns null
        val analyzer = BugReportAnalyzer(
            ctx, resolver, BugReportFixtures.modules(), TombstoneParser(), WakelockParser(), GetpropParser(),
        )

        val run = async(Dispatchers.IO, start = CoroutineStart.LAZY) { analyzer.analyze(mockk<Uri>(relaxed = true)) }
        job = run
        val thrown = runCatching { run.await() }.exceptionOrNull()

        assertTrue("a cancelled read is never returned as a (partial) result: $thrown",
            thrown is CancellationException)
        assertTrue("the cancel landed mid-read", afterCancel.get() >= 0)
        assertTrue("bytes read after the cancel: ${afterCancel.get()} of ${bytes.size}",
            afterCancel.get() <= MAX_AFTER_CANCEL)
    }

    private companion object {
        const val SEED = 490L
        const val SECTIONS = 2_000
        const val LINES_PER_SECTION = 60
        const val CANCEL_AT = 64L * 1024
        /** A few read-ahead buffers and one section; the zip is about 1.2 MB. */
        const val MAX_AFTER_CANCEL = 128L * 1024
    }
}
