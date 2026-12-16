package com.androdr.scanner

import android.content.ContentResolver
import android.content.Context
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.net.Uri
import android.provider.OpenableColumns
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ImportArchiveSizeTest {
    private val uri = mockk<Uri>(relaxed = true)

    private fun cursor(size: Long?): Cursor = mockk(relaxed = true) {
        every { getColumnIndex(OpenableColumns.SIZE) } returns 0
        every { moveToFirst() } returns true
        every { isNull(0) } returns (size == null)
        every { getLong(0) } returns (size ?: 0L)
    }

    private fun context(cursor: Cursor?, afdLength: Long? = null, queryThrows: Boolean = false): Context {
        val resolver = mockk<ContentResolver>()
        if (queryThrows) {
            every { resolver.query(any(), any(), any(), any(), any(), any()) } throws SecurityException("denied")
        } else {
            every { resolver.query(any(), any(), any(), any(), any(), any()) } returns cursor
        }
        val afd = afdLength?.let { len -> mockk<AssetFileDescriptor>(relaxed = true) { every { length } returns len } }
        every { resolver.openAssetFileDescriptor(any(), "r", any()) } returns afd
        return mockk { every { contentResolver } returns resolver }
    }

    private fun size(ctx: Context) = runBlocking { ImportArchive.fileSize(ctx, uri) }

    /**
     * F4: the lookup runs interruptibly, so a caller's timeout interrupts a query blocked in an
     * interruptible wait; the interrupt ends the lookup (no descriptor fallback is tried after it).
     */
    @Test
    fun `a timed-out lookup is interrupted and tries no further source`() {
        val never = java.util.concurrent.CountDownLatch(1)
        val resolver = mockk<ContentResolver>()
        every { resolver.query(any(), any(), any(), any(), any(), any()) } answers { never.await(); null }
        every { resolver.openAssetFileDescriptor(any(), "r", any()) } returns null
        val ctx = mockk<Context> { every { contentResolver } returns resolver }

        val size = runBlocking { kotlinx.coroutines.withTimeoutOrNull(50L) { ImportArchive.fileSize(ctx, uri) } }

        assertNull(size)
        io.mockk.verify(exactly = 0) { resolver.openAssetFileDescriptor(any(), any(), any()) }
    }

    @Test
    fun `a size column of -1 gives null`() {
        assertNull(size(context(cursor(-1L))))
    }

    @Test
    fun `a known size column is returned`() {
        assertEquals(4_096L, size(context(cursor(4_096L))))
    }

    @Test
    fun `a missing size column falls back to the descriptor length`() {
        assertEquals(777L, size(context(cursor(null), afdLength = 777L)))
        assertEquals(777L, size(context(null, afdLength = 777L)))
    }

    @Test
    fun `an unknown descriptor length gives null`() {
        assertNull(size(context(cursor(null), afdLength = AssetFileDescriptor.UNKNOWN_LENGTH)))
    }

    @Test
    fun `a failing query still falls back to the descriptor length`() {
        assertEquals(555L, size(context(null, afdLength = 555L, queryThrows = true)))
    }

    @Test
    fun `no size column falls back to the descriptor length`() {
        val noColumn = mockk<Cursor>(relaxed = true) {
            every { getColumnIndex(OpenableColumns.SIZE) } returns -1
            every { moveToFirst() } returns true
        }
        assertEquals(321L, size(context(noColumn, afdLength = 321L)))
    }

    @Test
    fun `an empty cursor falls back to the descriptor length`() {
        val empty = mockk<Cursor>(relaxed = true) {
            every { getColumnIndex(OpenableColumns.SIZE) } returns 0
            every { moveToFirst() } returns false
        }
        assertEquals(654L, size(context(empty, afdLength = 654L)))
    }

    @Test
    fun `a failing descriptor after an unknown size gives null instead of failing`() {
        val ctx = context(cursor(null))
        every { ctx.contentResolver.openAssetFileDescriptor(any(), "r", any()) } throws SecurityException("denied")
        assertNull(size(ctx))
    }

    @Test
    fun `a provider exception gives null instead of failing`() {
        assertNull(size(context(null, queryThrows = true)))
    }
}
