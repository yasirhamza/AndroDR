package com.androdr.scanner.bugreport

import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader

/** Sections of a dumpstate file plus the capture time its header states (epoch ms, read with the import's clock). */
data class DumpstateSections(val sections: Map<String, String>, val captureTimeMs: Long?)

class DumpsysSectionParser {

    companion object {
        /** How many lines a read goes between cancellation checks inside a headerless block (#490). */
        const val CANCEL_CHECK_LINES = 512

        // "== dumpstate: 2026-03-28 10:15:30" is the report's own capture time, on the capture
        // device's wall clock with no offset: read with the import's DumpsysClock (ruling R27).
        private val CAPTURE_HEADER =
            Regex("""^==\s*dumpstate:\s*(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})""")

        private val DUMP_HEADER = Regex("""^-*\s*DUMP OF SERVICE (\S+?):\s*$""")
        private val DASHED_HEADER = Regex("""^-+ SERVICE (\S+?) -+$""")
        // Real dumpstate titles the section with its command: "------ SYSTEM PROPERTIES (getprop) ------"
        // (AOSP RunCommand titles); the bare form is kept for older/synthetic reports. The section
        // ends at the next dashed line, "------ 0.053s was the duration of 'SYSTEM PROPERTIES' ------".
        private val SYSTEM_PROPS_HEADER = Regex("""^-+\s*SYSTEM PROPERTIES(\s*\([^)]*\))?\s*-+$""")
        private val GENERIC_DASHED_SECTION = Regex("""^-{3,}\s*\S.*\S\s*-{3,}$""")

        private fun isDelimiter(line: String): Boolean =
            DUMP_HEADER.containsMatchIn(line) || DASHED_HEADER.containsMatchIn(line)

        private fun isSectionBoundary(line: String): Boolean =
            isDelimiter(line) || GENERIC_DASHED_SECTION.containsMatchIn(line)

        private fun extractServiceName(line: String): String? {
            // Cheap pre-filter: delimiter lines are always of one of two
            // shapes — either they contain the literal substring "DUMP OF
            // SERVICE" (the DUMP_HEADER form) or they start with '-' (the
            // DASHED_HEADER form). Any other line cannot possibly match
            // either regex, so skip the regex dispatch entirely.
            //
            // On a real-device bug report, dumpstate.txt is typically
            // 30-60 MB of ~500k-600k lines. Without this pre-filter, we do
            // TWO regex .find() operations per line — ~1M regex invocations
            // total. On-device measurement showed that was 12.9 seconds of
            // wall time for a 32 MB bug report. With the pre-filter, ~99.5%
            // of lines exit here before any regex work is attempted,
            // reducing that phase to ~1.5 seconds (roughly 10×).
            if (!line.startsWith("-") && !line.contains("DUMP OF SERVICE")) return null
            return DUMP_HEADER.find(line)?.groupValues?.get(1)
                ?: DASHED_HEADER.find(line)?.groupValues?.get(1)
        }
    }

    fun extractSection(stream: InputStream, serviceName: String): String? =
        extractSections(stream, setOf(serviceName))[serviceName]

    fun extractSections(
        stream: InputStream,
        serviceNames: Set<String>
    ): Map<String, String> = extractSectionsAndHeader(stream, serviceNames).sections

    /**
     * [checkCancelled] runs at every section header and every [CANCEL_CHECK_LINES] lines, and throws to stop the read (the importer passes
     * its coroutine's `ensureActive`, #490); it changes no result.
     */
    fun extractSectionsAndHeader(
        stream: InputStream,
        serviceNames: Set<String>,
        clock: DumpsysClock = DumpsysClock.ASSUMED_UTC,
        checkCancelled: () -> Unit = {},
    ): DumpstateSections {
        val results = mutableMapOf<String, StringBuilder>()
        var currentSection: String? = null
        var captureTimeMs: Long? = null

        var lines = 0
        BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
            reader.forEachLine { line ->
                lines++
                if (captureTimeMs == null && line.startsWith("==")) {
                    captureTimeMs = parseCaptureHeader(line, clock)
                }
                val name = extractServiceName(line)
                // At every section, and every CANCEL_CHECK_LINES lines inside one (logcat has no headers).
                if (name != null || lines % CANCEL_CHECK_LINES == 0) checkCancelled()
                if (name != null) {
                    currentSection = if (name in serviceNames) {
                        results[name] = StringBuilder()
                        name
                    } else {
                        null
                    }
                } else if (currentSection != null) {
                    results[currentSection!!]!!.appendLine(line)
                }
            }
        }

        return DumpstateSections(results.mapValues { it.value.toString() }, captureTimeMs)
    }

    private fun parseCaptureHeader(line: String, clock: DumpsysClock): Long? {
        val m = CAPTURE_HEADER.find(line)?.groupValues ?: return null
        return runCatching {
            clock.epochMs(java.time.LocalDateTime.of(
                m[1].toInt(), m[2].toInt(), m[3].toInt(), m[4].toInt(), m[5].toInt(), m[6].toInt()
            ))
        }.getOrNull()
    }

    /** [checkCancelled] runs at every dashed (section) line and every [CANCEL_CHECK_LINES] lines. */
    fun extractSystemProperties(stream: InputStream, checkCancelled: () -> Unit = {}): String? {
        val sb = StringBuilder()
        var inSection = false

        BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
            var line = reader.readLine()
            var lines = 0
            while (line != null) {
                // Every section starts with a dashed line, and a headerless block is checked every
                // CANCEL_CHECK_LINES lines: a cancel ends the read there (#490 F2).
                lines++
                if (line.startsWith("-") || lines % CANCEL_CHECK_LINES == 0) checkCancelled()
                when {
                    !inSection && SYSTEM_PROPS_HEADER.containsMatchIn(line) -> inSection = true
                    inSection && (isSectionBoundary(line) || SYSTEM_PROPS_HEADER.containsMatchIn(line)) ->
                        return sb.toString()
                    inSection -> sb.appendLine(line)
                }
                line = reader.readLine()
            }
        }

        return if (inSection) sb.toString() else null
    }

}
