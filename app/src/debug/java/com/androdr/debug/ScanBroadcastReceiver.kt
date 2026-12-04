package com.androdr.debug

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import com.androdr.data.db.FeedHealthDao
import com.androdr.data.db.IndicatorDao
import com.androdr.data.repo.CveRepository
import com.androdr.ioc.IndicatorResolver
import com.androdr.ioc.IndicatorUpdater
import com.androdr.ioc.IntelRefresher
import com.androdr.ioc.KnownAppUpdater
import com.androdr.reporting.ReportExporter
import com.androdr.scanner.ScanOrchestrator
import com.androdr.sigma.SigmaRuleEngine
import com.androdr.sigma.SigmaRuleFeed
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import java.io.File
import javax.inject.Inject

@AndroidEntryPoint
class ScanBroadcastReceiver : BroadcastReceiver() {

    @Inject lateinit var scanOrchestrator: ScanOrchestrator
    @Inject lateinit var cveRepository: CveRepository
    @Inject lateinit var indicatorUpdater: IndicatorUpdater
    @Inject lateinit var knownAppUpdater: KnownAppUpdater
    @Inject lateinit var sigmaRuleFeed: SigmaRuleFeed
    @Inject lateinit var sigmaRuleEngine: SigmaRuleEngine
    @Inject lateinit var reportExporter: ReportExporter
    @Inject lateinit var indicatorDao: IndicatorDao
    @Inject lateinit var indicatorResolver: IndicatorResolver
    @Inject lateinit var intelRefresher: IntelRefresher
    @Inject lateinit var feedHealthDao: FeedHealthDao

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action
        if (action !in HANDLED_ACTIONS) return
        // Null for the intel refresh, which outlasts the broadcast time limit (see holdsBroadcast).
        val pending = if (AdversaryIntel.holdsBroadcast(action)) goAsync() else null
        CoroutineScope(Dispatchers.IO).launch {
            try {
                if (action == AdversarySeed.ACTION_SEED_CERT) {
                    seedCert(intent.getStringExtra(AdversarySeed.EXTRA_CERT_HASH))
                } else if (action == AdversaryIntel.ACTION_REFRESH_INTEL) {
                    val outDir = context.getExternalFilesDir(null) ?: return@launch
                    refreshIntel(File(outDir, AdversaryIntel.FILE_NAME))
                } else if (action == ACTION_UPDATE) {
                    doUpdate()
                    Log.i(TAG, "Update complete")
                } else {
                    val scan = scanOrchestrator.runFullScan().scan
                    // The one report path: the harness reads the same report a user exports,
                    // with this scan's own stored telemetry. No logcat: a log line naming a path,
                    // domain or finding title would satisfy (or trip) a harness pattern.
                    val outDir = context.getExternalFilesDir(null) ?: return@launch
                    reportExporter.writeTo(File(outDir, "androdr_last_report.txt"), scan, includeLog = false)
                    Log.i(TAG, "Scan complete, report written to ${outDir.absolutePath}")
                }
            } catch (e: Exception) {
                Log.e(TAG, "$action failed", e)
            } finally {
                pending?.finish()
            }
        }
    }

    /**
     * Stores the adversary harness's cert-hash row and reloads the indicator cache (cert lookups are
     * answered from that cache, never from Room directly). The harness waits for refreshCache()'s own
     * log line. The app keeps running, so the DNS monitor other scenarios need stays on.
     */
    private suspend fun seedCert(hash: String?) {
        val row = AdversarySeed.certIndicator(hash, System.currentTimeMillis())
        if (row == null) {
            Log.e(TAG, AdversarySeed.LOG_REFUSED)
            return
        }
        indicatorDao.upsertAll(listOf(row))
        indicatorResolver.refreshCache()
        Log.i(TAG, AdversarySeed.LOG_SEEDED)
    }

    /**
     * The full IntelRefresher run a phone does (feed_health recorded, floor committed), then the
     * status file run.sh's signed-release scenarios assert on. The file is written last, so its
     * presence means the refresh finished.
     */
    private suspend fun refreshIntel(out: File) {
        val report = intelRefresher.refreshAll()
        val lines = AdversaryIntel.statusLines(report.sigmaRemoteRules, feedHealthDao.getAll())
        out.writeText(lines.joinToString("\n", postfix = "\n"))
        Log.i(TAG, "Intel refresh complete")
    }

    @Suppress("TooGenericExceptionCaught")
    private suspend fun doUpdate() = coroutineScope {
        val a = async { indicatorUpdater.update() }
        val b = async { knownAppUpdater.update() }
        a.await(); b.await()
        try {
            sigmaRuleEngine.setRemoteRules(sigmaRuleFeed.fetch())
        } catch (_: Exception) {}
        cveRepository.refresh()
        Log.i(TAG, "CVE DB: ${cveRepository.getActivelyExploitedCount()} actively exploited CVEs loaded")
    }

    companion object {
        private const val TAG = "ScanBroadcastReceiver"
        private const val ACTION_SCAN = "com.androdr.ACTION_SCAN"
        private const val ACTION_UPDATE = "com.androdr.ACTION_UPDATE"
        private val HANDLED_ACTIONS =
            setOf(ACTION_SCAN, ACTION_UPDATE, AdversarySeed.ACTION_SEED_CERT, AdversaryIntel.ACTION_REFRESH_INTEL)
    }
}
