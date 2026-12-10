package com.androdr.ui.bugreport

import android.net.Uri
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.androdr.data.model.ScanResult
import com.androdr.data.repo.FindingsRepository
import com.androdr.data.repo.ScanRepository
import com.androdr.reporting.ReportExporter
import com.androdr.scanner.ArtifactType
import com.androdr.data.store.Preflight
import com.androdr.scanner.ImportCard
import com.androdr.scanner.ImportController
import com.androdr.scanner.ImportPreflight
import com.androdr.scanner.ImportProgress
import com.androdr.scanner.ImportState
import com.androdr.scanner.lastDone
import com.androdr.scanner.IntrusionLogStats
import com.androdr.sigma.Finding
import dagger.hilt.android.lifecycle.HiltViewModel
import androidx.paging.PagingData
import androidx.paging.cachedIn
import androidx.paging.filter
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.mapLatest
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class BugReportViewModel @Inject constructor(
    private val controller: ImportController,
    private val importPreflight: ImportPreflight,
    private val reportExporter: ReportExporter,
    private val findingsRepository: FindingsRepository,
    private val scanRepository: ScanRepository,
) : ViewModel() {

    /**
     * #490: the import itself runs in the app-scoped [ImportController], so leaving this screen never
     * cancels it; everything below that describes the import is derived from the controller's state.
     * A ViewModel created while an import runs therefore shows it running, and one created after an
     * import ended shows how it ended (in this process: a process restart starts from Idle).
     */
    private fun <T> derived(of: (ImportState) -> T): StateFlow<T> =
        controller.state.map(of).stateIn(viewModelScope, SharingStarted.Eagerly, of(controller.state.value))

    /** A saved import the screen shows, and its scan as the store reads it back (null when it has none). */
    private data class Shown(val done: ImportState.Done, val scan: ScanResult?)

    /**
     * #490 F3: the last saved import, which a cancelled or failed import leaves standing (the cancel
     * dialog promises "your previous import stays"), read back from the store by its scan id: a scan
     * deleted in History since is gone, so the screen shows neither its card nor its findings, and
     * cannot export it. Null while an import runs or before any import was saved.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    private val shown: StateFlow<Shown?> = controller.state
        .map { it.lastDone }
        .distinctUntilChanged()
        .flatMapLatest { done ->
            when {
                done == null -> flowOf(null)
                // No session produced a scan: nothing in the store can be deleted from under it.
                done.scanId == null -> flowOf(Shown(done, null))
                else -> scanRepository.savedScan(done.scanId).map { scan -> scan?.let { Shown(done, it) } }
            }
        }
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)

    private fun <T> shownAs(of: (Shown?) -> T): StateFlow<T> =
        shown.map(of).stateIn(viewModelScope, SharingStarted.Eagerly, of(shown.value))

    /**
     * The scan the shown import was saved as, or null while none is shown. Its records are in the
     * store: the screen links to the Timeline filtered to this scan (C3; the hand-built bug-report
     * timeline is retired), and Export writes this scan's report.
     */
    private val importScan: StateFlow<ScanResult?> = shownAs { it?.scan }
    val importScanId: StateFlow<Long?> = shownAs { it?.scan?.id }

    /**
     * The shown import's triggered findings, informational ones excluded, paged from its
     * `scan_finding` rows (every one is stored, spec §5.5); empty while none is shown.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    val findings: Flow<PagingData<Finding>> = importScanId
        .flatMapLatest { id ->
            if (id == null) flowOf(PagingData.empty()) else findingsRepository.forScan(id)
                .map { page -> page.filter { it.level.lowercase() != "informational" } }
        }
        .cachedIn(viewModelScope)

    /** How many findings [findings] lists in all (0 while none is shown). */
    @OptIn(ExperimentalCoroutinesApi::class)
    val shownCount: StateFlow<Int> = importScan.mapLatest(::shownCountOf)
        .stateIn(viewModelScope, SharingStarted.Eagerly, 0)

    /** Non-null when the shown import was an intrusion-log import (#342). */
    val intrusionLogSummary: StateFlow<IntrusionLogStats?> = shownAs { it?.done?.intrusionStats }

    /**
     * Which artifact the sniffer actually routed the shown import to (#356), or null while none is
     * shown. One screen accepts both a bug report and an intrusion log export, so its result copy
     * must name what was ACTUALLY analyzed — "your system diagnostic was analyzed" over an intrusion
     * log import is not a cosmetic slip in a forensic tool, it misidentifies the evidence. It always
     * names the import whose results are shown, so a failed import cannot leave a wrong label.
     */
    val analyzedArtifact: StateFlow<ArtifactType?> = shownAs { it?.done?.artifact }

    /** What the shown import stored: new / already-stored / dropped-duplicate facts, tripped bounds, space notice. */
    val importCard: StateFlow<ImportCard?> = shownAs { it?.done?.card }

    /**
     * True when the results on screen are the PREVIOUS import's: the last import failed or was
     * stopped, saved nothing, and the one before it stays. The screen then labels them as such and
     * never words them as the result of the file just picked (a security tool must not imply an
     * abandoned or unreadable file was checked; #356).
     */
    val shownIsPrevious: StateFlow<Boolean> = combine(controller.state, shown, ::isPrevious)
        .stateIn(viewModelScope, SharingStarted.Eagerly, isPrevious(controller.state.value, shown.value))

    /** When the previous import shown under [shownIsPrevious] was saved (its scan's time); null otherwise. */
    val previousImportTime: StateFlow<Long?> = combine(controller.state, shown) { state, shown ->
        shown?.scan?.timestamp?.takeIf { isPrevious(state, shown) }
    }.stateIn(viewModelScope, SharingStarted.Eagerly,
        shown.value?.scan?.timestamp?.takeIf { isPrevious(controller.state.value, shown.value) })

    /** True after the last import was stopped (cancelled): nothing from it was saved. */
    val importStopped: StateFlow<Boolean> = derived { it is ImportState.Cancelled }

    private fun isPrevious(state: ImportState, shown: Shown?): Boolean =
        (state is ImportState.Failed || state is ImportState.Cancelled) && shown != null

    /** Non-null while the storage preflight waits for the user's "Import anyway" (or cancel). */
    private val _preflightPrompt = MutableStateFlow<PreflightPrompt?>(null)
    val preflightPrompt: StateFlow<PreflightPrompt?> = _preflightPrompt.asStateFlow()

    /** True while the size preflight runs (a cloud provider can take a while); picks are ignored meanwhile. */
    private val _checkingSize = MutableStateFlow(false)
    val checkingSize: StateFlow<Boolean> = _checkingSize.asStateFlow()

    /** The preflight's estimate for the import about to start, carried into its card; null when unknown. */
    private var importEstimate: Long? = null

    val isAnalyzing: StateFlow<Boolean> = derived { it is ImportState.Running }

    /** The running import's progress; null unless an import is running. */
    val progress: StateFlow<ImportProgress?> = derived { (it as? ImportState.Running)?.progress }

    /** True while the size check or the analysis runs; the picker is disabled meanwhile. */
    val importBusy: StateFlow<Boolean> = combine(_checkingSize, isAnalyzing) { a, b -> a || b }
        .stateIn(viewModelScope, SharingStarted.Eagerly, _checkingSize.value || isAnalyzing.value)

    /** True once an analysis has a result to show: a failure, or a saved import (the last one, which
     *  a cancel leaves standing) whose scan is still saved. Used to render a completion confirmation
     *  distinct from the pre-analysis idle state — the bug in #148 was that the UI couldn't tell
     *  those apart. A cancel with no earlier import, or a deleted scan, is the idle state again. */
    val analysisFinished: StateFlow<Boolean> = combine(controller.state, shown) { state, shown ->
        state is ImportState.Failed || (state !is ImportState.Running && shown != null)
    }.stateIn(viewModelScope, SharingStarted.Eagerly,
        controller.state.value.let { it is ImportState.Failed || (it !is ImportState.Running && shown.value != null) })

    /** Non-null when the most recent analysis threw an unrecoverable error: its message, capped for the card. */
    val errorMessage: StateFlow<String?> = derived { (it as? ImportState.Failed)?.message?.let(::cardMessage) }

    /** Emits a [Uri] when a report is ready to share; null when idle or after consumption. */
    private val _shareUri = MutableStateFlow<Uri?>(null)
    val shareUri: StateFlow<Uri?> = _shareUri.asStateFlow()

    private val _exporting = MutableStateFlow(false)
    val exporting: StateFlow<Boolean> = _exporting.asStateFlow()

    /**
     * User-facing instructions for generating a bug report.
     * Sourced from BugReportAnalyzer via the orchestrator.
     */
    val instructions: String = """
        How to create a system diagnostic for AndroDR to scan:

        1. Enable Developer Options (if not already enabled):
           • Open Settings → About Phone
           • Tap "Build Number" seven times until you see "You are now a developer!"

        2. Open Developer Options:
           • Go to Settings → System → Developer Options
             (on some devices: Settings → Developer Options)

        3. Create the system diagnostic:
           • Scroll down to find "Take Bug Report"
           • Tap it, then select "Full Report" for the most thorough scan
           • Wait for the diagnostic to be created (this can take 1–3 minutes)
           • When notified, tap the notification to share the file

        4. Import into AndroDR:
           • In the share sheet, choose "AndroDR" to import directly
           • Or save the .zip file and use the "Select Diagnostic File" button

        Note: System diagnostics contain detailed device information. Only share
        them with applications you trust. AndroDR processes everything entirely
        on your device — nothing is uploaded to external servers.
    """.trimIndent()

    /**
     * Entry point for a picked file: runs the storage preflight first. Plenty of room starts the
     * import; a tight (or unknown) estimate raises [preflightPrompt] and waits for
     * [confirmImportAnyway] or [dismissPreflight].
     */
    @Suppress("TooGenericExceptionCaught")
    fun onFilePicked(uri: Uri) {
        // The controller's own state, not the derived isAnalyzing, which can trail it by a dispatch.
        if (controller.state.value is ImportState.Running || _preflightPrompt.value != null ||
            _checkingSize.value
        ) {
            return
        }
        _checkingSize.value = true
        viewModelScope.launch {
            try {
                val verdict = try {
                    importPreflight.check(uri)
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Log.w(TAG, "preflight failed; asking with an unknown size", e)
                    null
                }
                importEstimate = (verdict as? Preflight.Tight)?.estimate
                when (verdict) {
                    Preflight.Ok -> analyzeUri(uri)
                    is Preflight.Tight -> _preflightPrompt.value = PreflightPrompt(uri, verdict.estimate, verdict.free)
                    // The measurement itself failed: say so, and never invent a free-space figure.
                    null -> _preflightPrompt.value = PreflightPrompt(uri, null, null)
                }
            } finally {
                _checkingSize.value = false
            }
        }
    }

    /** The user chose "Import anyway" on the preflight dialog. */
    fun confirmImportAnyway() {
        val prompt = _preflightPrompt.value ?: return
        _preflightPrompt.value = null
        analyzeUri(prompt.uri)
    }

    /** The user cancelled the preflight dialog; nothing is imported. */
    fun dismissPreflight() {
        _preflightPrompt.value = null
    }

    /**
     * Starts importing the artifact zip at the given [uri] — either a bug report or an Advanced
     * Protection Intrusion Logging export (#342);
     * [com.androdr.scanner.ScanOrchestrator.analyzeArtifact] sniffs which one
     * it is. #490: the import runs in the app-scoped [ImportController]; a pick while one already
     * runs is ignored. [isAnalyzing], [progress], [findings], [importScanId], [importCard] and
     * [intrusionLogSummary] follow it.
     */
    fun analyzeUri(uri: Uri) {
        // false: another import (started from another screen) is running; this pick is dropped.
        if (!controller.start(uri, importEstimate)) Log.i(TAG, "an import is already running; pick ignored")
    }

    /** Stops the running import: nothing from it is saved, and the previous import stays. */
    fun cancelImport() {
        controller.cancel()
    }

    /**
     * Exports the shown import's report (its findings and its stored records) to a cached text file
     * through the one report path ([ReportExporter.export], spec §7) and emits its FileProvider URI
     * via [shareUri] for sharing. Does nothing until an import has been saved, nor for a scan deleted
     * meanwhile (re-checked here, ahead of the store's change notice).
     */
    fun exportReport() {
        if (_exporting.value) return
        val scan = importScan.value ?: return
        viewModelScope.launch {
            _exporting.value = true
            try {
                if (scanRepository.isSaved(scan.id)) _shareUri.value = reportExporter.export(scan)
            } finally {
                _exporting.value = false
            }
        }
    }

    /** A failed count read shows 0 rather than ending the flow (it used to fail the import's error card). */
    @Suppress("TooGenericExceptionCaught")
    private suspend fun shownCountOf(scan: ScanResult?): Int = try {
        scan?.let { findingsRepository.shownCount(it.id) } ?: 0
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (e: Exception) {
        Log.w(TAG, "shown count unreadable", e)
        0
    }

    /** Call after the share intent has been launched to reset the URI state. */
    fun onShareConsumed() {
        _shareUri.value = null
    }

    internal companion object {
        private const val TAG = "BugReportViewModel"

        const val MAX_ERROR_MESSAGE_LEN = 280

        /**
         * The error card's text. Capped to keep zip/IO exception messages (which often embed long
         * content:// URIs and stack-frame-like strings) from overflowing the card on small screens.
         */
        internal fun cardMessage(raw: String): String =
            if (raw.length > MAX_ERROR_MESSAGE_LEN) raw.take(MAX_ERROR_MESSAGE_LEN) + "…" else raw
    }
}
