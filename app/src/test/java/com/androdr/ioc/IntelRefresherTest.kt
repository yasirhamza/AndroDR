package com.androdr.ioc

import com.androdr.data.db.FeedHealthDao
import com.androdr.data.model.FeedHealth
import com.androdr.data.model.Indicator
import com.androdr.data.repo.CveRepository
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.IntegrityStatus
import com.androdr.integrity.ReleaseCheck
import com.androdr.integrity.ReleaseIndex
import com.androdr.integrity.SignedReleaseVerifier
import com.androdr.sigma.SigmaRule
import com.androdr.sigma.SigmaRuleEngine
import com.androdr.sigma.SigmaRuleFeed
import io.mockk.coEvery
import io.mockk.verify
import io.mockk.every
import io.mockk.coVerify
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.advanceUntilIdle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Guards the shared refresh path (#244). Every entry point — the periodic
 * worker, the pre-scan refresh, and the manual Settings "Update" button — routes
 * through [IntelRefresher.refreshAll], so proving refreshAll records feed_health
 * for every feed proves the manual path records it too. The manual bug was that
 * SettingsViewModel called the updaters directly and wrote no health row; that is
 * now structurally impossible (the updaters are no longer injected there).
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class IntelRefresherTest {

    private val dao = mockk<FeedHealthDao>(relaxed = true)
    private val recorder = FeedHealthRecorder(dao)

    private val indicatorUpdater = mockk<IndicatorUpdater>()
    private val knownAppUpdater = mockk<KnownAppUpdater>()
    private val publicRepoIocFeed = mockk<PublicRepoIocFeed>()
    // relaxed: refreshPublicRepoIoc calls the Unit refreshCache() on success.
    private val knownAppResolver = mockk<KnownAppResolver>(relaxed = true)
    private val oemPrefixResolver = mockk<OemPrefixResolver>()
    private val brandImpersonationResolver = mockk<BrandImpersonationResolver>()
    private val trackerRegistry = mockk<TrackerRegistry>()
    private val sigmaRuleFeed = mockk<SigmaRuleFeed>()
    // relaxed: refreshSigmaRules calls the Unit setRemoteRules(...) on success.
    private val sigmaRuleEngine = mockk<SigmaRuleEngine>(relaxed = true)
    // relaxed: refreshCveDatabase logs getActivelyExploitedCount() on success.
    private val cveRepository = mockk<CveRepository>(relaxed = true)
    private val iocDataManifest = mockk<IocDataManifest>()
    // relaxed: commit(...) is the floor raise under test.
    private val releaseVerifier = mockk<SignedReleaseVerifier>(relaxed = true)

    private val index = ReleaseIndex(version = 1_000L, manifestHashes = mapOf("rules.sha256" to "a"))
    private val verified = ReleaseCheck(null, index)

    private fun refresher(
        indicatorResolver: IndicatorResolver = mockk(relaxed = true),
        healthRecorder: FeedHealthRecorder = recorder,
        engine: SigmaRuleEngine = sigmaRuleEngine,
    ) = IntelRefresher(
        indicatorUpdater, indicatorResolver, knownAppUpdater, publicRepoIocFeed, knownAppResolver,
        oemPrefixResolver, brandImpersonationResolver, trackerRegistry, sigmaRuleFeed, engine,
        cveRepository, healthRecorder, iocDataManifest, releaseVerifier,
    )

    private fun allFeedsSucceed() {
        coEvery { indicatorUpdater.update(any()) } returns 100
        coEvery { knownAppUpdater.update() } returns 50
        coEvery { publicRepoIocFeed.update() } returns UpdateResult(written = 200, evicted = 0)
        coEvery { oemPrefixResolver.refresh() } returns 10
        coEvery { brandImpersonationResolver.refresh() } returns 25
        coEvery { trackerRegistry.refresh() } returns 428
        coEvery { sigmaRuleFeed.fetchWithRelease() } returns
            (listOf(mockk<SigmaRule>(), mockk<SigmaRule>()) to verified)
        coEvery { iocDataManifest.releaseCheck() } returns verified
        every { sigmaRuleFeed.lastRejected } returns emptyList()
        coEvery { cveRepository.refresh() } returns 5
    }

    @Test
    fun `refreshAll records health for every feed and reports per-feed counts`() = runTest {
        allFeedsSucceed()

        val report = refresher().refreshAll(skipIfRefreshedWithinMs = 0L)

        assertFalse(report.skipped)
        assertEquals(100, report.indicators)
        assertEquals(50, report.knownApps)
        assertEquals(10, report.oemPrefixes)
        assertEquals(25, report.brandRegistry)
        assertEquals(428, report.trackerRegistry)
        assertEquals(2, report.sigmaRemoteRules)
        assertEquals(5, report.cveReachable)
        assertEquals(150, report.bulkFetchedCount)

        // A success row (lastSuccessAt stamped, streak cleared) for all eight feeds.
        for (feedId in listOf(
            FeedHealthRecorder.FEED_INDICATORS,
            FeedHealthRecorder.FEED_KNOWN_APPS,
            FeedHealthRecorder.FEED_PUBLIC_REPO_IOC,
            FeedHealthRecorder.FEED_OEM_PREFIXES,
            FeedHealthRecorder.FEED_BRAND_REGISTRY,
            FeedHealthRecorder.FEED_TRACKER_REGISTRY,
            FeedHealthRecorder.FEED_SIGMA_RULES,
            FeedHealthRecorder.FEED_CVE,
        )) {
            coVerify {
                dao.upsert(match<FeedHealth> {
                    it.feedId == feedId && it.lastSuccessAt > 0L && it.consecutiveFailures == 0
                })
            }
        }
    }

    @Test
    fun `a single feed failure still records health for the others and does not abort`() = runTest {
        allFeedsSucceed()
        // CVE feed unreachable this run (returns 0 = failure per the empty-is-failure contract).
        coEvery { cveRepository.refresh() } returns 0
        coEvery { dao.get(FeedHealthRecorder.FEED_CVE) } returns null

        val report = refresher().refreshAll(skipIfRefreshedWithinMs = 0L)

        assertEquals(0, report.cveReachable)
        assertEquals(100, report.indicators) // the rest still ran
        // CVE recorded as a failure (streak incremented, no success stamp).
        coVerify {
            dao.upsert(match<FeedHealth> {
                it.feedId == FeedHealthRecorder.FEED_CVE && it.consecutiveFailures == 1
            })
        }
        // A healthy sibling still got its success row.
        coVerify {
            dao.upsert(match<FeedHealth> {
                it.feedId == FeedHealthRecorder.FEED_SIGMA_RULES && it.lastSuccessAt > 0L
            })
        }
    }

    @Test
    fun `skip window returns a skipped report and records nothing`() = runTest {
        allFeedsSucceed()
        val refresher = refresher()
        refresher.refreshAll(skipIfRefreshedWithinMs = 0L) // establishes lastRefreshAt

        val second = refresher.refreshAll(skipIfRefreshedWithinMs = Long.MAX_VALUE)

        assertTrue("second refresh within the window must skip", second.skipped)
        assertEquals(0, second.bulkFetchedCount)
        // The skip must record nothing: only the first refresh's 7 rows exist,
        // so a regressed skip guard that re-ran the feeds would push this past 7.
        coVerify(exactly = 8) { dao.upsert(any()) }
    }

    @Test
    fun `the rules a fetch loaded reach the engine together with the files it rejected`() = runTest {
        // #288: the rejections describe the rule set they were fetched with. Handing
        // them over separately would let a later empty fetch clear them while the
        // engine kept the rule set, and a still-missing rule would read as resolved.
        allFeedsSucceed()
        val rejected = listOf(SigmaRuleFeed.RejectedRuleFile("x.yml", "androdr-950", "unknown field"))
        every { sigmaRuleFeed.lastRejected } returns rejected

        refresher().refreshAll()

        verify { sigmaRuleEngine.setRemoteRules(any(), rejected) }
    }

    // ── One cache rebuild per refresh, after the rules-repo write (plan B1) ──

    @Test
    fun `rows written only by the rules-repo feed are visible when refreshAll returns`() = runTest {
        allFeedsSucceed()
        val fakeDao = FakeIndicatorDao()
        val bundledPackages = mockk<IocDatabase>()
        every { bundledPackages.isKnownBadPackage(any()) } returns null
        val resolver = IndicatorResolver(
            fakeDao, bundledPackages, mockk(relaxed = true), mockk(relaxed = true), mockk(relaxed = true)
        )
        coEvery { publicRepoIocFeed.update() } coAnswers {
            fakeDao.upsertAll(listOf(
                Indicator(type = "package", value = "com.rules.only", family = "RulesFam",
                    source = PublicRepoIocFeed.SOURCE_ID, fetchedAt = 1L),
                Indicator(type = "domain", value = "rules-only.example", family = "RulesFam",
                    source = PublicRepoIocFeed.SOURCE_ID, fetchedAt = 1L),
            ))
            UpdateResult(written = 2, evicted = 0)
        }

        refresher(resolver).refreshAll()

        assertNotNull(resolver.isKnownBadPackage("com.rules.only"))
        assertNotNull(resolver.isKnownBadDomain("rules-only.example"))
    }

    @Test
    fun `refreshAll rebuilds the resolver cache exactly once whatever the rules-repo update did`() = runTest {
        for (result in listOf(
            UpdateResult(written = 5, evicted = 0),
            UpdateResult(written = 0, evicted = 3),
            UpdateResult(written = 0, evicted = 0),
        )) {
            allFeedsSucceed()
            coEvery { publicRepoIocFeed.update() } returns result
            val resolver = mockk<IndicatorResolver>(relaxed = true)

            refresher(resolver).refreshAll()

            coVerify(exactly = 1) { resolver.refreshCache() }
            coVerify { indicatorUpdater.update(refreshCache = false) }
        }
    }

    @Test
    fun `a cancelled refresh still rebuilds the cache once`() = runTest {
        allFeedsSucceed()
        val started = CompletableDeferred<Unit>()
        coEvery { knownAppUpdater.update() } coAnswers { started.complete(Unit); awaitCancellation() }
        val resolver = mockk<IndicatorResolver>(relaxed = true)

        val job = launch(start = CoroutineStart.UNDISPATCHED) { refresher(resolver).refreshAll() }
        advanceUntilIdle()
        started.await()
        job.cancelAndJoin()

        coVerify(exactly = 1) { resolver.refreshCache() }
    }

    @Test
    fun `a failing cache rebuild does not stop the later steps`() = runTest {
        allFeedsSucceed()
        val resolver = mockk<IndicatorResolver>()
        coEvery { resolver.refreshCache() } throws IllegalStateException("boom")

        val report = refresher(resolver).refreshAll()

        assertEquals(5, report.cveReachable)
        assertEquals(10, report.oemPrefixes)
        coVerify { cveRepository.refresh() }
    }

    // ── Task 6 (#238): integrity reasons, floor commit, mismatch escalation ──

    /** In-memory feed_health table, so a test can read the row a refresh left behind. */
    private class FakeFeedHealthDao : FeedHealthDao {
        val rows = HashMap<String, FeedHealth>()
        val writes = ArrayList<FeedHealth>()
        override suspend fun get(feedId: String): FeedHealth? = rows[feedId]
        override suspend fun getAll(): List<FeedHealth> = rows.values.toList()
        override suspend fun upsert(health: FeedHealth) { writes += health; rows[health.feedId] = health }
        override suspend fun staleSince(threshold: Long): List<FeedHealth> =
            rows.values.filter { it.lastSuccessAt < threshold }
    }

    private fun writesFor(dao: FakeFeedHealthDao, feedId: String) = dao.writes.filter { it.feedId == feedId }

    @Test
    fun `signature failure recorded with fixed code not exception text`() = runTest {
        allFeedsSucceed()
        val dao = FakeFeedHealthDao()
        coEvery { sigmaRuleFeed.fetchWithRelease() } returns
            (emptyList<SigmaRule>() to ReleaseCheck(IntegrityReason.SIGNATURE_INVALID, null))

        refresher(healthRecorder = FeedHealthRecorder(dao)).refreshAll()

        val writes = writesFor(dao, FeedHealthRecorder.FEED_SIGMA_RULES)
        assertEquals("exactly one health write for the feed", 1, writes.size)
        assertEquals("signature_invalid", writes.single().lastError)
        assertEquals(1, writes.single().consecutiveFailures)
    }

    @Test
    fun `ioc-data mismatch is recorded once with its code`() = runTest {
        allFeedsSucceed()
        val dao = FakeFeedHealthDao()
        coEvery { publicRepoIocFeed.update() } returns UpdateResult(written = 0, evicted = 0)
        coEvery { iocDataManifest.releaseCheck() } returns ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null)

        refresher(healthRecorder = FeedHealthRecorder(dao)).refreshAll()

        val writes = writesFor(dao, FeedHealthRecorder.FEED_PUBLIC_REPO_IOC)
        assertEquals("exactly one health write for the feed", 1, writes.size)
        assertEquals("release_mismatch", writes.single().lastError)
        assertEquals(1, writes.single().consecutiveFailures)
    }

    @Test
    fun `an integrity reason is recorded even when custom rule URLs returned rules`() = runTest {
        allFeedsSucceed()
        val dao = FakeFeedHealthDao()
        val custom = listOf(mockk<SigmaRule>())
        coEvery { sigmaRuleFeed.fetchWithRelease() } returns
            (custom to ReleaseCheck(IntegrityReason.ROLLBACK_REFUSED, null))

        refresher(healthRecorder = FeedHealthRecorder(dao)).refreshAll()

        val writes = writesFor(dao, FeedHealthRecorder.FEED_SIGMA_RULES)
        assertEquals(1, writes.size)
        assertEquals("rollback_refused", writes.single().lastError)
        verify { sigmaRuleEngine.setRemoteRules(custom, any()) }
    }

    @Test
    fun `floor committed only when both feeds verified`() = runTest {
        allFeedsSucceed()

        refresher().refreshAll()

        coVerify(exactly = 1) { releaseVerifier.commit(index) }
    }

    @Test
    fun `no commit when ioc-data mismatched`() = runTest {
        allFeedsSucceed()
        coEvery { iocDataManifest.releaseCheck() } returns ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null)

        refresher().refreshAll()

        coVerify(exactly = 0) { releaseVerifier.commit(any()) }
    }

    @Test
    fun `no commit when rules were refused`() = runTest {
        allFeedsSucceed()
        coEvery { sigmaRuleFeed.fetchWithRelease() } returns
            (emptyList<SigmaRule>() to ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null))

        refresher().refreshAll()

        coVerify(exactly = 0) { releaseVerifier.commit(any()) }
    }

    @Test
    fun `no commit when the two feeds verified against different releases`() = runTest {
        allFeedsSucceed()
        coEvery { iocDataManifest.releaseCheck() } returns ReleaseCheck(null, index.copy(version = 2_000L))

        refresher().refreshAll()

        coVerify(exactly = 0) { releaseVerifier.commit(any()) }
    }

    @Test
    fun `no commit when the rules fetch did not evaluate the release this refresh`() = runTest {
        allFeedsSucceed()
        coEvery { sigmaRuleFeed.fetchWithRelease() } throws IllegalStateException("boom")

        refresher().refreshAll()

        coVerify(exactly = 0) { releaseVerifier.commit(any()) }
    }

    @Test
    fun `the refresher uses its own fetch's release check, not the feed's shared lastRelease`() = runTest {
        // A concurrent bootstrap fetch may have left a success in lastRelease; this refresh refused.
        allFeedsSucceed()
        every { sigmaRuleFeed.lastRelease } returns verified
        coEvery { sigmaRuleFeed.fetchWithRelease() } returns
            (emptyList<SigmaRule>() to ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null))

        refresher().refreshAll()

        coVerify(exactly = 0) { releaseVerifier.commit(any()) }
    }

    @Test
    fun `mid-publish mismatch keeps previous in-memory rules`() = runTest {
        allFeedsSucceed()
        val engine = SigmaRuleEngine(mockk(relaxed = true))
        val earlier = mockk<SigmaRule>()
        every { earlier.id } returns "androdr-remote-1"
        coEvery { sigmaRuleFeed.fetchWithRelease() } returns (listOf(earlier) to verified)
        val refresher = refresher(engine = engine)
        refresher.refreshAll()
        assertTrue(engine.hasRemoteRules())

        coEvery { sigmaRuleFeed.fetchWithRelease() } returns
            (emptyList<SigmaRule>() to ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null))
        refresher.refreshAll()

        assertTrue("earlier remote rules survive a mismatched refresh", engine.hasRemoteRules())
        assertEquals(listOf("androdr-remote-1"), engine.getRules().map { it.id })
    }

    @Test
    fun `a mismatch on two consecutive refreshes escalates to a security failure`() = runTest {
        allFeedsSucceed()
        val dao = FakeFeedHealthDao()
        coEvery { publicRepoIocFeed.update() } returns UpdateResult(written = 0, evicted = 0)
        coEvery { iocDataManifest.releaseCheck() } returns ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null)
        val refresher = refresher(healthRecorder = FeedHealthRecorder(dao))

        refresher.refreshAll()
        assertFalse("one mismatch is an outage", IntegrityStatus.isSecurityFailure(dao.getAll()))

        refresher.refreshAll()
        assertTrue("a persistent mismatch is a security failure", IntegrityStatus.isSecurityFailure(dao.getAll()))
    }
}
