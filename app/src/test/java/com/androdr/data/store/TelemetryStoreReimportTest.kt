package com.androdr.data.store

import android.database.Cursor
import com.androdr.data.model.NetworkTelemetry
import com.androdr.data.model.ScanState
import com.androdr.data.model.TelemetrySource
import com.androdr.data.store.StoreFixture.Companion.app
import com.androdr.data.store.StoreFixture.Companion.dns
import com.androdr.scanner.ChunkedScanWriter
import com.androdr.sigma.StoreRecord
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.security.MessageDigest
import java.util.zip.Deflater
import kotlin.random.Random

/**
 * Characterization of [TelemetryStore.persistChunk] for fresh imports and re-imports (#490): the
 * full [ChunkResult], the row counts, and a digest of every stored row, pinned on the store as it
 * was before re-imports stopped encoding records whose fact already exists. The golden digests cover
 * deflated bodies, so they depend on the JDK's zlib output: a JDK whose zlib deflates differently
 * changes them without any change in the store.
 */
@RunWith(RobolectricTestRunner::class)
class TelemetryStoreReimportTest {
    private val f = StoreFixture(recordSql = false)

    @After fun tearDown() = f.close()

    private val chunk = ChunkedScanWriter.CHUNK_SIZE
    private val total = chunk + EXTRA
    private val src = TelemetrySource.INTRUSION_LOG_IMPORT

    private fun network(n: Int, capturedAt: Long): List<StoreRecord> {
        val rnd = Random(SEED)
        return List(n) {
            StoreRecord(NetworkTelemetry(
                destinationIp = "10.${rnd.nextInt(256)}.${rnd.nextInt(256)}.${rnd.nextInt(256)}",
                destinationPort = listOf(443, 80, 53).random(rnd), protocol = null, appUid = 10_000 + rnd.nextInt(50),
                appName = "com.app${rnd.nextInt(20)}", timestamp = 1_729_600_000_000L + rnd.nextLong(86_400_000L),
                source = src, capturedAt = capturedAt,
            ).toFieldMap())
        }
    }

    /** Persists [records] for [scanId] the way the writer splits them: one counter, [chunk]-sized chunks. */
    private suspend fun import(scanId: Long, records: List<StoreRecord>, capturedAt: Long): List<ChunkResult> {
        val counter = OccurrenceCounter()
        return records.chunked(chunk).mapIndexed { i, part ->
            f.persist(scanId, "network_monitor", part, source = src, capturedAt = capturedAt,
                firstOrdinal = i * chunk, counter = counter)
        }
    }

    @Suppress("LongParameterList")
    private fun assertResult(
        r: ChunkResult, observed: Int, newFacts: Int, alreadyStored: Int, duplicatesDropped: Int,
        ids: LongArray, isEvent: BooleanArray, observedNow: BooleanArray,
    ) {
        assertEquals("observed", observed, r.observed)
        assertEquals("newFacts", newFacts, r.newFacts)
        assertEquals("alreadyStored", alreadyStored, r.alreadyStored)
        assertEquals("duplicatesDropped", duplicatesDropped, r.duplicatesDropped)
        assertArrayEquals("factIdByChunkIndex", ids, r.factIdByChunkIndex)
        assertArrayEquals("isEventByChunkIndex", isEvent, r.isEventByChunkIndex)
        assertArrayEquals("observedThisScanByChunkIndex", observedNow, r.observedThisScanByChunkIndex)
    }

    /**
     * F12: what an ignored `INSERT OR IGNORE` does to the AUTOINCREMENT fact id sequence, on this
     * schema and SQLite. Pins the comment in [TelemetryStore.persistChunk] (and the spec's A2).
     */
    @Test
    fun `an ignored INSERT OR IGNORE uses up a fact id`() {
        val db = f.db.openHelper.writableDatabase
        fun insert(verb: String, key: Int) = db.execSQL(
            "$verb INTO telemetry_record (service, factKey, timePrecision, bodyHash, firstSource, " +
                "firstCapturedAt, firstStrippedKeys) VALUES ('svc', x'0$key', 'EXACT', x'00', 'LIVE_SCAN', 0, 0)"
        )
        fun seq() = f.count("SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'telemetry_record'")
        insert("INSERT", 1)
        val first = seq()
        repeat(3) { insert("INSERT OR IGNORE", 1) }
        assertEquals("each ignored insert advances the sequence", first + 3, seq())
        insert("INSERT", 2)
        assertEquals("so the next new fact's id skips the three", first + 4,
            f.count("SELECT id FROM telemetry_record WHERE factKey = x'02'"))
    }

    /** Rows in `record_body`, `telemetry_record`, `scan_record`, then the fact id sequence. */
    private fun counts() = listOf("record_body", "telemetry_record", "scan_record")
        .map { f.count("SELECT COUNT(*) FROM $it") } +
        f.count("SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'telemetry_record'")

    /** SHA-256 over every row of [tables] (blobs as hex), in a stable order. */
    private fun digest(vararg tables: String): String {
        val order = mapOf("record_body" to "hash", "telemetry_record" to "id",
            "scan_record" to "scanId, service, ordinal")
        val md = MessageDigest.getInstance("SHA-256")
        for (t in tables) {
            f.db.openHelper.readableDatabase.query("SELECT * FROM $t ORDER BY ${order.getValue(t)}").use { c ->
                while (c.moveToNext()) {
                    for (i in 0 until c.columnCount) {
                        val v = when (c.getType(i)) {
                            Cursor.FIELD_TYPE_NULL -> "∅"
                            Cursor.FIELD_TYPE_BLOB -> TelemetryStore.hex(c.getBlob(i))
                            else -> c.getString(i)
                        }
                        md.update("${c.getColumnName(i)}=$v|".toByteArray())
                    }
                    md.update("\n".toByteArray())
                }
            }
        }
        return TelemetryStore.hex(md.digest())
    }

    private fun ids(range: LongRange) = range.toList().toLongArray()
    private fun all(n: Int, v: Boolean) = BooleanArray(n) { v }

    @Test
    fun `fresh import over two chunks writes every record once`() = runBlocking {
        f.scan(1L)
        val (a, b) = import(1L, network(total, 111L), 111L)
        assertResult(a, observed = chunk, newFacts = chunk, alreadyStored = 0, duplicatesDropped = 0,
            ids = ids(1L..chunk), isEvent = all(chunk, true), observedNow = all(chunk, true))
        assertResult(b, observed = EXTRA, newFacts = EXTRA, alreadyStored = 0, duplicatesDropped = 0,
            ids = ids(chunk + 1L..total), isEvent = all(EXTRA, true), observedNow = all(EXTRA, true))
        assertEquals(listOf(total.toLong(), total.toLong(), total.toLong(), total.toLong()), counts())
        assertEquals(FRESH_DIGEST, digest("record_body", "telemetry_record", "scan_record"))
    }

    @Test
    fun `re-import under a new scan stores nothing new`() = runBlocking {
        f.scan(1L)
        import(1L, network(total, 111L), 111L)
        val stored = digest("record_body", "telemetry_record")
        f.scan(2L)
        val (a, b) = import(2L, network(total, 222L), 222L)
        assertResult(a, observed = chunk, newFacts = 0, alreadyStored = chunk, duplicatesDropped = 0,
            ids = ids(1L..chunk), isEvent = all(chunk, true), observedNow = all(chunk, true))
        assertResult(b, observed = EXTRA, newFacts = 0, alreadyStored = EXTRA, duplicatesDropped = 0,
            ids = ids(chunk + 1L..total), isEvent = all(EXTRA, true), observedNow = all(EXTRA, true))
        // Every ignored fact insert used up an id, so the sequence moved by a whole import.
        assertEquals(listOf(total.toLong(), total.toLong(), 2L * total, 2L * total), counts())
        assertEquals(stored, digest("record_body", "telemetry_record"))
        assertEquals(REIMPORT_DIGEST, digest("record_body", "telemetry_record", "scan_record"))
    }

    @Test
    fun `same key twice in one chunk - first is new, second is a dropped duplicate`() = runBlocking {
        f.scan(1L)
        val r = f.persist(1L, "dns_monitor", listOf(dns("a.example", key = "k1"), dns("b.example", key = "k2"),
            dns("a.example", key = "k1")))
        assertResult(r, observed = 2, newFacts = 2, alreadyStored = 0, duplicatesDropped = 1,
            ids = longArrayOf(1, 2, 1), isEvent = all(3, true), observedNow = booleanArrayOf(true, true, false))
        // A key stored earlier, repeated, next to a new key repeated. An ignored fact insert uses
        // up an id, so the new key's id is its chunk position past the sequence (4 + 1).
        f.scan(2L)
        val m = f.persist(2L, "dns_monitor", listOf(dns("b.example", key = "k2"), dns("c.example", key = "k3"),
            dns("c.example", key = "k3"), dns("b.example", key = "k2")))
        assertResult(m, observed = 2, newFacts = 1, alreadyStored = 2, duplicatesDropped = 2,
            ids = longArrayOf(2, 5, 5, 2), isEvent = all(4, true),
            observedNow = booleanArrayOf(true, true, false, false))
        assertEquals(listOf(3L, 3L, 4L, 7L), counts())
    }

    @Test
    fun `id-less repeated records get distinct keys and are found again with a fresh counter`() = runBlocking {
        f.scan(1L)
        val r = f.persist(1L, "dns_monitor", listOf(dns("a.example"), dns("a.example")))
        assertResult(r, observed = 2, newFacts = 2, alreadyStored = 0, duplicatesDropped = 0,
            ids = longArrayOf(1, 2), isEvent = all(2, true), observedNow = all(2, true))
        f.scan(2L)
        val again = f.persist(2L, "dns_monitor", listOf(dns("a.example"), dns("a.example")))
        assertResult(again, observed = 2, newFacts = 0, alreadyStored = 2, duplicatesDropped = 0,
            ids = longArrayOf(1, 2), isEvent = all(2, true), observedNow = all(2, true))
        // The counter advances over stored records too, so a third copy is the third fact.
        f.scan(3L)
        val more = f.persist(3L, "dns_monitor", listOf(dns("a.example"), dns("a.example"), dns("a.example")))
        assertResult(more, observed = 3, newFacts = 1, alreadyStored = 2, duplicatesDropped = 0,
            ids = longArrayOf(1, 2, 7), isEvent = all(3, true), observedNow = all(3, true))
        // One counter across two chunks: the copy in the second chunk is occurrence 1 again.
        f.scan(4L)
        val counter = OccurrenceCounter()
        val c1 = f.persist(4L, "dns_monitor", listOf(dns("a.example")), counter = counter)
        val c2 = f.persist(4L, "dns_monitor", listOf(dns("a.example")), firstOrdinal = 1, counter = counter)
        assertArrayEquals(longArrayOf(1), c1.factIdByChunkIndex)
        assertArrayEquals(longArrayOf(2), c2.factIdByChunkIndex)
        assertEquals(listOf(1L, 3L, 9L, 9L), counts())
    }

    @Test
    fun `live events already observed by a complete live scan are skipped`() = runBlocking {
        val e1 = dns("e1.example", key = "dns:1")
        val e2 = dns("e2.example", key = "dns:2")
        val e3 = dns("e3.example", key = "dns:3")
        val e4 = dns("e4.example", key = "dns:4")
        f.scan(1L)
        f.persist(1L, "dns_monitor", listOf(e1, e2), live = true)
        f.persist(1L, "app_scanner", listOf(app("com.x")), live = true)
        f.setState(1L, ScanState.COMPLETE)
        f.scan(2L)
        f.persist(2L, "dns_monitor", listOf(e3), live = true)
        f.scan(3L)
        val r = f.persist(3L, "dns_monitor", listOf(e1, e3, e4, e1, e4, e2), live = true)
        assertResult(r, observed = 2, newFacts = 1, alreadyStored = 4, duplicatesDropped = 1,
            ids = longArrayOf(1, 4, 7, 1, 7, 2), isEvent = all(6, true),
            observedNow = booleanArrayOf(false, true, true, false, false, false))
        // A snapshot record is never skipped.
        val s = f.persist(3L, "app_scanner", listOf(app("com.x")), live = true)
        assertResult(s, observed = 1, newFacts = 0, alreadyStored = 1, duplicatesDropped = 0,
            ids = longArrayOf(3), isEvent = all(1, false), observedNow = all(1, true))
        assertEquals(listOf(5L, 5L, 7L, 11L), counts())
    }

    /** A [Deflater] that counts the bodies it is reset for (the codec resets it once per encode). */
    private class CountingDeflater : Deflater() {
        var encodes = 0
        override fun reset() {
            encodes++
            super.reset()
        }
    }

    /** Runs [import] with one [CountingDeflater] and returns how many bodies it deflated. */
    private suspend fun deflatesFor(scanId: Long, records: List<StoreRecord>, capturedAt: Long, live: Boolean): Int {
        val deflater = CountingDeflater()
        val counter = OccurrenceCounter()
        try {
            records.chunked(chunk).forEachIndexed { i, part ->
                f.store.persistChunk(
                    scanId, "network_monitor", src, capturedAt, part, i * chunk, counter, deflater, live,
                )
            }
        } finally {
            deflater.end()
        }
        return deflater.encodes
    }

    @Test
    fun `a re-import deflates only the records whose fact is new`() = runBlocking {
        f.scan(1L)
        assertEquals(total, deflatesFor(1L, network(total, 111L), 111L, live = false))
        f.scan(2L)
        assertEquals(0, deflatesFor(2L, network(total, 222L), 222L, live = false))
        f.scan(3L)
        val grown = network(total + EXTRA, 333L)
        assertEquals(EXTRA, deflatesFor(3L, grown, 333L, live = true))
    }

    companion object {
        private const val EXTRA = 200
        private const val SEED = 42
        private const val FRESH_DIGEST = "77bc3d479dd7d755df6f2159ed0dd9ea22ed21aa28290160154c33121bd7911a"
        private const val REIMPORT_DIGEST = "0c901d2288d846e0224ed8fed93a33e24f5c156e368c235077fb66f6f677bb08"
    }
}
