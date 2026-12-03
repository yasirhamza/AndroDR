package com.androdr.ioc

import com.androdr.data.db.FeedHealthDao
import com.androdr.data.model.FeedHealth
import com.androdr.data.model.Indicator
import com.androdr.data.repo.CveRepository
import com.androdr.integrity.FailureRun
import com.androdr.integrity.FakeFailureRunTracker
import com.androdr.integrity.IntelRule114
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.IntegrityStatus
import com.androdr.integrity.ReleaseCheck
import com.androdr.integrity.ReleaseIndex
import com.androdr.integrity.SignedReleaseVerifier
import com.androdr.sigma.SigmaRule
import com.androdr.sigma.SigmaRuleEngine
import com.androdr.sigma.SigmaRuleFeed
import io.mockk.Runs
import io.mockk.coEvery
import io.mockk.coVerifyOrder
import io.mockk.verify
import io.mockk.every
import io.mockk.coVerify
import io.mockk.just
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
    private val recorder = FeedHealthRecorder(dao, FakeFailureRunTracker())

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

    private fun remote(
        default: List<SigmaRule>?,
        release: ReleaseCheck = verified,
        custom: List<SigmaRule> = emptyList(),
        defaultRejected: List<SigmaRuleFeed.RejectedRuleFile> = emptyList(),
    ) = SigmaRuleFeed.RemoteRules(
        default = default?.let { SigmaRuleFeed.RuleSet(it, defaultRejected) },
        custom = SigmaRuleFeed.RuleSet(custom, emptyList()),
        release = release,
    )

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
        coEvery { sigmaRuleFeed.fetch() } returns remote(listOf(mockk<SigmaRule>(), mockk<SigmaRule>()))
        coEvery { iocDataManifest.releaseCheck() } returns verified
        every { iocDataManifest.resetFileFailures() } just Runs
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
        val fetched = remote(listOf(mockk()), defaultRejected = rejected)
        coEvery { sigmaRuleFeed.fetch() } returns fetched

        refresher().refreshAll()

        verify { sigmaRuleEngine.setRemoteRules(fetched) }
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

    // ── #238: integrity reasons, floor commit, failure tracking ──

    private fun writesFor(dao: FakeFeedHealthDao, feedId: String) = dao.writes.filter { it.feedId == feedId }

    @Test
    fun `signature failure recorded with fixed code not exception text`() = runTest {
        allFeedsSucceed()
        val dao = FakeFeedHealthDao()
        coEvery { sigmaRuleFeed.fetch() } returns remote(null, ReleaseCheck(IntegrityReason.SIGNATURE_INVALID, null))

        refresher(healthRecorder = FeedHealthRecorder(dao, FakeFailureRunTracker())).refreshAll()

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

        refresher(healthRecorder = FeedHealthRecorder(dao, FakeFailureRunTracker())).refreshAll()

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
        val fetched = remote(null, ReleaseCheck(IntegrityReason.ROLLBACK_REFUSED, null), custom = custom)
        coEvery { sigmaRuleFeed.fetch() } returns fetched

        refresher(healthRecorder = FeedHealthRecorder(dao, FakeFailureRunTracker())).refreshAll()

        val writes = writesFor(dao, FeedHealthRecorder.FEED_SIGMA_RULES)
        assertEquals(1, writes.size)
        assertEquals("rollback_refused", writes.single().lastError)
        verify { sigmaRuleEngine.setRemoteRules(fetched) }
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
        coEvery { sigmaRuleFeed.fetch() } returns remote(null, ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null))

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
        coEvery { sigmaRuleFeed.fetch() } throws IllegalStateException("boom")

        refresher().refreshAll()

        coVerify(exactly = 0) { releaseVerifier.commit(any()) }
    }

    @Test
    fun `no commit when some signed rule files failed even though others loaded`() = runTest {
        allFeedsSucceed()
        coEvery { sigmaRuleFeed.fetch() } returns
            remote(listOf(mockk()), ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null))

        refresher().refreshAll()

        coVerify(exactly = 0) { releaseVerifier.commit(any()) }
    }

    @Test
    fun `every ioc-data consumer runs after the failure reset and before the curated-IOC release check`() = runTest {
        // A manifest-listed file that fails in ANY consumer must reach public_repo_ioc's check.
        allFeedsSucceed()

        refresher().refreshAll()

        coVerifyOrder {
            iocDataManifest.resetFileFailures()
            oemPrefixResolver.refresh()
            brandImpersonationResolver.refresh()
            trackerRegistry.refresh()
            publicRepoIocFeed.update()
            iocDataManifest.releaseCheck()
        }
    }

    @Test
    fun `mid-publish mismatch keeps previous in-memory rules`() = runTest {
        allFeedsSucceed()
        val engine = SigmaRuleEngine(mockk(relaxed = true))
        val earlier = mockk<SigmaRule>()
        every { earlier.id } returns "androdr-remote-1"
        coEvery { sigmaRuleFeed.fetch() } returns remote(listOf(earlier))
        val refresher = refresher(engine = engine)
        refresher.refreshAll()
        assertTrue(engine.hasRemoteRules())

        coEvery { sigmaRuleFeed.fetch() } returns remote(null, ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null))
        refresher.refreshAll()

        assertTrue("earlier remote rules survive a mismatched refresh", engine.hasRemoteRules())
        assertEquals(listOf("androdr-remote-1"), engine.getRules().map { it.id })
    }

    @Test
    fun `a mismatch lasting past an hour fires androdr-114, a brief one does not`() = runTest {
        allFeedsSucceed()
        val dao = FakeFeedHealthDao()
        val tracker = FakeFailureRunTracker()
        var now = 1_000_000L
        coEvery { publicRepoIocFeed.update() } returns UpdateResult(written = 0, evicted = 0)
        coEvery { iocDataManifest.releaseCheck() } returns ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null)
        val refresher = refresher(healthRecorder = FeedHealthRecorder(dao, tracker) { now })
        val feeds = FeedHealthRecorder.CRITICAL_FEEDS
        suspend fun fires() = IntelRule114.fires(
            IntegrityStatus.facts(
                dao.getAll(), tracker.sinceFor(FailureRun.INTEGRITY, feeds), tracker.sinceFor(FailureRun.ANY, feeds),
            ),
        )

        refresher.refreshAll()
        now += 5 * 60 * 1000L
        refresher.refreshAll() // a second manual refresh minutes later
        assertFalse("a mismatch minutes old is the post-publish window", fires())

        now += 12 * 60 * 60 * 1000L
        refresher.refreshAll()
        assertTrue("a mismatch persisting 12h fires", fires())
    }
}
