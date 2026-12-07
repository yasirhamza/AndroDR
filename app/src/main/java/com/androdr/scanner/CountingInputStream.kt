package com.androdr.scanner

import java.io.FilterInputStream
import java.io.InputStream

/**
 * Reports every byte read from or skipped over in [inner] to [onBytes] (#490 import progress).
 * A result of -1 (end of stream) or 0 reports nothing.
 */
class CountingInputStream(inner: InputStream, private val onBytes: (Long) -> Unit) : FilterInputStream(inner) {
    override fun read(): Int {
        val b = super.read()
        if (b >= 0) onBytes(1L)
        return b
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        val n = super.read(b, off, len)
        if (n > 0) onBytes(n.toLong())
        return n
    }

    override fun skip(n: Long): Long {
        val skipped = super.skip(n)
        if (skipped > 0) onBytes(skipped)
        return skipped
    }
}
