package com.androdr.ioc

import com.androdr.data.db.FeedHealthDao
import com.androdr.data.model.FeedHealth

/** In-memory feed_health table, so a test can read the row a refresh left behind. */
class FakeFeedHealthDao : FeedHealthDao {
    val rows = HashMap<String, FeedHealth>()
    val writes = ArrayList<FeedHealth>()
    override suspend fun get(feedId: String): FeedHealth? = rows[feedId]
    override suspend fun getAll(): List<FeedHealth> = rows.values.toList()
    override suspend fun upsert(health: FeedHealth) { writes += health; rows[health.feedId] = health }
    override suspend fun staleSince(threshold: Long): List<FeedHealth> =
        rows.values.filter { it.lastSuccessAt < threshold }
}
