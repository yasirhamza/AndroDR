package com.androdr.integrity

/** In-memory [FailureRunTracker]. */
class FakeFailureRunTracker : FailureRunTracker {
    val values = HashMap<Pair<FailureRun, String>, Long>()
    override suspend fun since(run: FailureRun, feedId: String): Long? = values[run to feedId]
    override suspend fun setSince(run: FailureRun, feedId: String, since: Long?) {
        if (since == null) values.remove(run to feedId) else values[run to feedId] = since
    }
}
