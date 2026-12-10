package com.androdr.scanner

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayInputStream

class CountingInputStreamTest {
    private val data = ByteArray(100) { it.toByte() }

    @Test
    fun `single reads, array reads, skip and EOF add up to exactly the input length`() {
        var counted = 0L
        val calls = mutableListOf<Long>()
        CountingInputStream(ByteArrayInputStream(data)) { counted += it; calls += it }.use { s ->
            repeat(3) { s.read() }
            s.read(ByteArray(10))
            s.read(ByteArray(20), 5, 7)
            s.skip(30)
            val buf = ByteArray(64)
            while (s.read(buf) != -1) { /* drain */ }
            assertEquals(-1, s.read())
            assertEquals(-1, s.read(buf, 0, buf.size))
            assertEquals(0L, s.skip(5))
            s.read(buf, 0, 0) // 0 or -1 depending on the stream; neither is counted
        }
        assertEquals(100L, counted)
        // An EOF (-1) or empty (0) result never reaches the callback.
        assertEquals(calls.filter { it > 0 }, calls)
    }
}
