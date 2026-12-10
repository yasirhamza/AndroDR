package com.androdr.ui.bugreport

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.androdr.R
import com.androdr.scanner.ImportPhase
import com.androdr.scanner.ImportProgress

private const val PERCENT = 100

/** Live progress of an import, with a confirmed Cancel while the import can still be cancelled. */
@Composable
fun ImportProgressCard(progress: ImportProgress, onCancel: () -> Unit, modifier: Modifier = Modifier) {
    var confirming by remember { mutableStateOf(false) }
    val canCancel = progress.cancellable && progress.phase != ImportPhase.STOPPING
    LaunchedEffect(canCancel) { if (!canCancel) confirming = false }
    val context = LocalContext.current
    val locale = context.resources.configuration.locales[0]
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val stopping = progress.phase == ImportPhase.STOPPING
            Text(
                text = stringResource(
                    when (progress.phase) {
                        ImportPhase.READING -> R.string.import_progress_title
                        ImportPhase.FINISHING -> R.string.import_progress_finishing
                        ImportPhase.STOPPING -> R.string.import_progress_stopping
                    }
                ),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
            )
            ProgressBar(if (stopping) null else progress.fraction)
            Text(
                text = countsText(context.resources, progress.records, progress.elapsedMs, locale),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            progress.timeLeftMs?.takeUnless { stopping }?.let {
                Text(
                    text = timeLeftText(context.resources, it),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (canCancel) {
                TextButton(onClick = { confirming = true }) {
                    Text(stringResource(R.string.import_progress_cancel))
                }
            }
        }
    }
    if (confirming && canCancel) {
        CancelConfirmDialog(
            onStop = {
                confirming = false
                onCancel()
            },
            onKeep = { confirming = false },
        )
    }
}

@Composable
private fun CancelConfirmDialog(onStop: () -> Unit, onKeep: () -> Unit) {
    AlertDialog(
        onDismissRequest = onKeep,
        text = { Text(stringResource(R.string.import_progress_cancel_confirm)) },
        confirmButton = { TextButton(onClick = onStop) { Text(stringResource(R.string.import_progress_cancel_stop)) } },
        dismissButton = { TextButton(onClick = onKeep) { Text(stringResource(R.string.import_progress_cancel_keep)) } },
    )
}

@Composable
private fun ProgressBar(fraction: Float?) {
    if (fraction == null) {
        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        return
    }
    val clamped = fraction.coerceIn(0f, 1f)
    val desc = stringResource(R.string.import_progress_semantics, (clamped * PERCENT).toInt())
    LinearProgressIndicator(
        progress = { clamped },
        modifier = Modifier.fillMaxWidth().semantics { contentDescription = desc },
    )
}
