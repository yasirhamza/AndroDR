package com.androdr.data.store

import org.junit.Assert.assertEquals
import org.junit.Test

class TelemetryStoreHexTest {
    @Test fun `hex matches String format for every byte value`() {
        val all = ByteArray(256) { it.toByte() }
        assertEquals(all.joinToString("") { "%02x".format(it) }, TelemetryStore.hex(all))
    }

    @Test fun `hex of an empty array is empty`() = assertEquals("", TelemetryStore.hex(ByteArray(0)))
}
