package com.androdr.integrity

/** In-memory [IntegrityTracker]. */
class FakeIntegrityTracker : IntegrityTracker {
    val values = HashMap<String, Long>()
    override suspend fun since(feedId: String): Long? = values[feedId]
    override suspend fun setSince(feedId: String, since: Long?) {
        if (since == null) values.remove(feedId) else values[feedId] = since
    }
}
