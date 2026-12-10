package com.androdr.ui.bugreport

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.paging.compose.collectAsLazyPagingItems
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.androdr.R
import com.androdr.scanner.ArtifactType
import com.androdr.ui.common.FindingCard
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * The import screen. An import's records live in the store (C3): the screen shows its findings and
 * import card, and links to the Timeline filtered to the import's scan ([onViewTimeline]).
 */
@Suppress("LongMethod") // Bug report screen combines file-picker launch, progress state,
// empty-state, completion confirmation, error card, findings list, Timeline link, and export.
// Splitting into child composables would require threading 5+ state flows through wrappers;
// keeping inline trades length for state-flow locality.
@Composable
fun BugReportScreen(
    onViewTimeline: (scanId: Long) -> Unit = {},
    viewModel: BugReportViewModel = hiltViewModel(),
) {
    val analyzedArtifact by viewModel.analyzedArtifact.collectAsStateWithLifecycle()
    val findings = viewModel.findings.collectAsLazyPagingItems()
    val shownCount by viewModel.shownCount.collectAsStateWithLifecycle()
    val importScanId by viewModel.importScanId.collectAsStateWithLifecycle()
    val intrusionSummary by viewModel.intrusionLogSummary.collectAsStateWithLifecycle()
    val isAnalyzing by viewModel.isAnalyzing.collectAsStateWithLifecycle()
    val progress by viewModel.progress.collectAsStateWithLifecycle()
    val analysisFinished by viewModel.analysisFinished.collectAsStateWithLifecycle()
    val errorMessage by viewModel.errorMessage.collectAsStateWithLifecycle()
    val shownIsPrevious by viewModel.shownIsPrevious.collectAsStateWithLifecycle()
    val previousImportTime by viewModel.previousImportTime.collectAsStateWithLifecycle()
    val importStopped by viewModel.importStopped.collectAsStateWithLifecycle()
    val exporting by viewModel.exporting.collectAsStateWithLifecycle()
    val shareUri by viewModel.shareUri.collectAsStateWithLifecycle()
    val importCard by viewModel.importCard.collectAsStateWithLifecycle()
    val importBusy by viewModel.importBusy.collectAsStateWithLifecycle()

    val context = LocalContext.current

    PreflightDialogHost(viewModel)

    var instructionsExpanded by remember { mutableStateOf(false) }
    var intrusionInstructionsExpanded by remember { mutableStateOf(false) }

    // Launch share intent when a report URI is ready
    LaunchedEffect(shareUri) {
        shareUri?.let { uri ->
            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, "AndroDR Deep Device Scan")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            context.startActivity(Intent.createChooser(shareIntent, "Share Analysis Report"))
            viewModel.onShareConsumed()
        }
    }

    // File picker launcher — filter for zip files
    val filePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri?.let { viewModel.onFilePicked(it) }
    }

    val hasResults = shownCount > 0

    Column(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            item {
                // How to create a bug report (expandable)
                InstructionsCard(
                    title = stringResource(R.string.bugreport_instructions_title),
                    body = viewModel.instructions,
                    expanded = instructionsExpanded,
                    onToggle = { instructionsExpanded = !instructionsExpanded }
                )
            }

            item {
                // #356: the same screen also accepts an Advanced Protection
                // intrusion log export, which is reachable from a completely
                // different Settings path — undiscoverable without this card.
                InstructionsCard(
                    title = stringResource(R.string.intrusion_log_instructions_title),
                    body = stringResource(R.string.intrusion_log_instructions_body),
                    expanded = intrusionInstructionsExpanded,
                    onToggle = { intrusionInstructionsExpanded = !intrusionInstructionsExpanded }
                )
            }

            item {
                // File picker button
                Button(
                    onClick = {
                        filePickerLauncher.launch(arrayOf("application/zip", "application/octet-stream"))
                    },
                    enabled = !importBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = Icons.Filled.FolderOpen,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(stringResource(R.string.bugreport_select_file))
                }
            }

            // Loading state
            val running = progress
            if (isAnalyzing && running != null) {
                item {
                    ImportProgressCard(
                        progress = running,
                        onCancel = viewModel::cancelImport,
                        modifier = Modifier.padding(vertical = 8.dp),
                    )
                }
            } else if (isAnalyzing) {
                item {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(32.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(16.dp)
                        ) {
                            CircularProgressIndicator(
                                color = MaterialTheme.colorScheme.primary
                            )
                            Text(
                                text = stringResource(R.string.bugreport_analyzing),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            // Pre-analysis empty state (initial, no analysis attempted yet)
            if (!isAnalyzing && !analysisFinished) {
                item {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 32.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.BugReport,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(64.dp)
                            )
                            Text(
                                text = stringResource(R.string.bugreport_empty_state),
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = stringResource(R.string.bugreport_empty_hint),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            // Error card — analysis threw an unhandled exception
            if (!isAnalyzing && analysisFinished && errorMessage != null) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer
                        )
                    ) {
                        Row(
                            modifier = Modifier.padding(16.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Error,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onErrorContainer
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    text = stringResource(R.string.bugreport_error_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onErrorContainer
                                )
                                Text(
                                    text = stringResource(
                                        R.string.bugreport_error_hint,
                                        errorMessage ?: ""
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                    maxLines = 6,
                                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }

            // A stopped or failed import saved nothing; what follows is the previous import's result
            // and is labelled so, never as the result of the file just picked (#356).
            if (!isAnalyzing) previousImportItems(importStopped, shownIsPrevious, previousImportTime)

            importCardItem(if (isAnalyzing) null else importCard)

            // The import's records are in the store: link to the Timeline filtered to its scan.
            if (!isAnalyzing) {
                importScanId?.let { scanId ->
                    item {
                        ImportTimelineLink(
                            onViewTimeline = { onViewTimeline(scanId) },
                            onExport = if (hasResults) null else viewModel::exportReport,
                            exporting = exporting,
                        )
                    }
                }
            }

            // Intrusion log summary card — shown whenever the imported artifact was an
            // Advanced Protection Intrusion Logging export (#342), independent of whether
            // any SIGMA rule triggered, so the user always sees what was actually analyzed.
            if (!isAnalyzing) {
                intrusionSummary?.let { s ->
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.surfaceContainerHighest
                            )
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                // Constructed once, not per recomposition (matches the
                                // ScanGroupHeader/HistoryScreen date-formatter pattern).
                                val summaryDateFmt = remember {
                                    SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
                                }
                                Text(
                                    text = stringResource(
                                        if (shownIsPrevious) R.string.intrusion_log_summary_title_previous
                                        else R.string.intrusion_log_summary_title
                                    ),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = stringResource(
                                        R.string.intrusion_log_summary_counts,
                                        s.dnsEventCount,
                                        s.connectEventCount,
                                        s.securityEventCount
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = stringResource(
                                        R.string.intrusion_log_summary_collapsed,
                                        s.duplicatesCollapsed,
                                        s.malformedLines
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                if (s.earliestEventMs != null && s.latestEventMs != null) {
                                    Text(
                                        text = stringResource(
                                            R.string.intrusion_log_summary_range,
                                            summaryDateFmt.format(Date(s.earliestEventMs)),
                                            summaryDateFmt.format(Date(s.latestEventMs))
                                        ),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Completion confirmation card — analysis succeeded but yielded no triggered findings.
            // Without this card the screen would revert to the idle empty-state and the user
            // could not distinguish success-with-no-signals from "spinner crashed silently".
            // Never after a stopped or failed import: that file was not checked (#490).
            if (!isAnalyzing && analysisFinished && errorMessage == null && !hasResults && !shownIsPrevious) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHighest
                        )
                    ) {
                        Row(
                            modifier = Modifier.padding(16.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Info,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    text = stringResource(R.string.bugreport_complete_clean_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    // #356: name the artifact that was ACTUALLY
                                    // analyzed — telling an intrusion-log importer
                                    // "your system diagnostic was analyzed"
                                    // misidentifies their evidence.
                                    text = if (analyzedArtifact == ArtifactType.INTRUSION_LOG) {
                                        stringResource(R.string.intrusion_log_complete_clean_hint)
                                    } else {
                                        stringResource(R.string.bugreport_complete_clean_hint)
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }

            // Analysis results — at least one triggered SIGMA finding
            if (!isAnalyzing && hasResults) {
                // Results header names the detected artifact type (#356).
                analyzedArtifactLabel(analyzedArtifact, shownIsPrevious)?.let { labelRes ->
                    item {
                        Text(
                            text = stringResource(labelRes),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                // Export button
                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        val totalCount = shownCount
                        Text(
                            text = stringResource(R.string.bugreport_finding_count, totalCount),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        OutlinedButton(
                            onClick = { viewModel.exportReport() },
                            enabled = !exporting
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Share,
                                contentDescription = stringResource(R.string.report_export_cd),
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.report_export_label))
                        }
                    }
                }

                // SIGMA findings (evaluated by rule engine), paged from the import's scan_finding rows.
                // Informational-level findings are left out here — they appear in timeline/export only.
                item {
                    Text(
                        text = stringResource(R.string.bugreport_rule_findings),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                items(count = findings.itemCount) { index ->
                    findings[index]?.let { FindingCard(finding = it) }
                }
            }
        }
    }
}

/**
 * One collapsible "how to obtain this artifact" card. Extracted (#356) so the
 * bug-report and intrusion-log instructions are the same component rather than
 * two copies of the header/divider/expand plumbing.
 */
@Composable
private fun InstructionsCard(
    title: String,
    body: String,
    expanded: Boolean,
    onToggle: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainer
        )
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Info,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                IconButton(onClick = onToggle) {
                    Icon(
                        imageVector = if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                        contentDescription = if (expanded) {
                            stringResource(R.string.cd_collapse)
                        } else {
                            stringResource(R.string.cd_expand)
                        }
                    )
                }
            }

            if (expanded) {
                Spacer(modifier = Modifier.height(12.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = body,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

/**
 * "View in Timeline" for the last import, plus Export when no finding card row offers it.
 */
@Composable
private fun ImportTimelineLink(onViewTimeline: () -> Unit, onExport: (() -> Unit)?, exporting: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
        verticalAlignment = Alignment.CenterVertically
    ) {
        OutlinedButton(onClick = onViewTimeline) {
            Text(stringResource(R.string.bugreport_view_timeline))
        }
        if (onExport != null) {
            OutlinedButton(onClick = onExport, enabled = !exporting) {
                Icon(
                    imageVector = Icons.Filled.Share,
                    contentDescription = stringResource(R.string.report_export_cd),
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.report_export_label))
            }
        }
    }
}

/**
 * The results-header string for the artifact the sniffer routed to (#356), or
 * null when no analysis has completed. UNRECOGNIZED never reaches the results
 * list — [BugReportViewModel] only records the two analyzed types.
 */
@StringRes
private fun analyzedArtifactLabel(type: ArtifactType?, previous: Boolean): Int? = when (type) {
    ArtifactType.BUG_REPORT ->
        if (previous) R.string.bugreport_previous_bug_report else R.string.bugreport_analyzed_bug_report
    ArtifactType.INTRUSION_LOG ->
        if (previous) R.string.bugreport_previous_intrusion_log else R.string.bugreport_analyzed_intrusion_log
    ArtifactType.UNRECOGNIZED, null -> null
}

/**
 * After a stopped import, a neutral "Import stopped" line; above the previous import's results (a stopped
 * or failed import leaves them standing), a header saying whose results they are and when it was saved.
 */
private fun LazyListScope.previousImportItems(stopped: Boolean, previous: Boolean, savedAt: Long?) {
    if (stopped) {
        item {
            Text(
                text = stringResource(R.string.bugreport_import_stopped),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
    if (previous) {
        item {
            val locale = LocalContext.current.resources.configuration.locales[0]
            Text(
                text = savedAt?.let {
                    stringResource(
                        R.string.bugreport_previous_import_header,
                        java.text.DateFormat.getDateTimeInstance(
                            java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT, locale
                        ).format(Date(it)),
                    )
                } ?: stringResource(R.string.bugreport_previous_import_header_undated),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}
