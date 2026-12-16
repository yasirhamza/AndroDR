package com.androdr.ui.dashboard

import androidx.test.core.app.ApplicationProvider
import com.androdr.data.repo.ScanRepository
import com.androdr.data.store.DnsDropLog
import com.androdr.data.store.DnsDropState
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * #490 F13: an import holds the store's writer lock for its whole run, so a Dashboard "Scan now"
 * meanwhile would queue silently behind it. The button follows the lock, as History's delete does.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class DashboardScanAllowedTest {
    @Before fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())
    @After fun tearDown() = Dispatchers.resetMain()

    @Test
    fun `scan is not offered while a scan or import holds the writer lock`() {
        val writer = MutableStateFlow(true)
        val repository = mockk<ScanRepository>(relaxed = true) { every { writerRunning } returns writer }
        val vm = DashboardViewModel(
            orchestrator = mockk(relaxed = true), repository = repository, findings = mockk(relaxed = true),
            indicatorDao = mockk(relaxed = true),
            iocDatabase = mockk { every { getAllBadPackages() } returns emptyList() },
            intelRefresher = mockk(relaxed = true), storageHealth = mockk(relaxed = true),
            dnsDropLog = mockk<DnsDropLog> { every { state } returns flowOf(DnsDropState(0L, 0L)) },
            privacyDao = mockk { every { latestCompleted() } returns flowOf(null) },
            settings = mockk {
                every { refusedTrackerCategories } returns flowOf(emptySet())
                every { privacyShowSystemApps } returns flowOf(false)
            },
            context = ApplicationProvider.getApplicationContext(),
        )
        assertFalse("an import runs: no scan to queue behind it", vm.scanAllowed.value)

        writer.value = false
        assertTrue(vm.scanAllowed.value)
    }

    @Test
    fun `source gate - the scan button is enabled by scanAllowed`() {
        val src = listOf("src/main/java", "app/src/main/java").map {
            java.io.File(it, "com/androdr/ui/dashboard/DashboardScreen.kt")
        }.first { it.isFile }.readText()
        assertTrue(src.contains("enabled = scanAllowed"))
    }
}
