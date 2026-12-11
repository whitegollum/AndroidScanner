// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.bruce

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.DeleteSweep
import androidx.compose.material.icons.outlined.Save
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.wgnetaudit.interact.bruce.DiagnosticFinding
import com.wgnetaudit.interact.bruce.FindingKind
import java.text.DateFormat
import java.util.Date

/** Panel de diagnóstico: contadores, fallos detectados y exportación del registro (SPEC-002 MB-3). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun DiagnosticsSheet(state: BruceState, actions: BruceActions, onDismiss: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        DiagnosticsContent(state, actions)
    }
}

@Composable
internal fun DiagnosticsContent(state: BruceState, actions: BruceActions) {
    val s = state.stats
    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(stringResource(R.string.bruce_diag_title), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
        Text(
            stringResource(if (state.settings.diagnostics) R.string.bruce_diag_recording else R.string.bruce_diag_not_recording, state.traceSize),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Stat(R.string.bruce_diag_packets, s.packets.toString())
        Stat(R.string.bruce_diag_rejected, s.rejectedHeaders.toString())
        Stat(R.string.bruce_diag_text, s.textBytes.toString())
        Stat(R.string.bruce_diag_dumps, "${s.dumpsRequested} / ${s.dumpsCompleted} / ${s.dumpsAborted}")
        Stat(R.string.bruce_diag_disconnects, s.disconnects.toString() + (s.lastDisconnectMs?.let { " · " + time(it) } ?: ""))
        HorizontalDivider()
        Text(stringResource(R.string.bruce_diag_findings), style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
        if (state.findings.isEmpty()) {
            Text(stringResource(R.string.bruce_diag_no_findings), style = MaterialTheme.typography.bodySmall)
        } else {
            SelectionContainer {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    state.findings.asReversed().forEach { FindingRow(it) }
                }
            }
        }
        Text(stringResource(R.string.bruce_diag_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton(onClick = actions.onExportDiagnostics) {
                Icon(Icons.Outlined.Save, contentDescription = null)
                Text(stringResource(R.string.bruce_diag_export), modifier = Modifier.padding(start = 4.dp))
            }
            OutlinedButton(onClick = actions.onClearDiagnostics) {
                Icon(Icons.Outlined.DeleteSweep, contentDescription = null)
                Text(stringResource(R.string.bruce_diag_clear), modifier = Modifier.padding(start = 4.dp))
            }
        }
    }
}

@Composable
private fun Stat(@StringRes label: Int, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(stringResource(label), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Text(value, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun FindingRow(f: DiagnosticFinding) {
    Column {
        Text("${time(f.timeMs)} · ${stringResource(findingLabel(f.kind))}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.error)
        Text(f.line, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
    }
}

private fun time(ms: Long): String = DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(ms))

@StringRes
internal fun findingLabel(kind: FindingKind): Int = when (kind) {
    FindingKind.PANIC -> R.string.bruce_finding_panic
    FindingKind.BACKTRACE -> R.string.bruce_finding_backtrace
    FindingKind.WATCHDOG -> R.string.bruce_finding_watchdog
    FindingKind.STACK_OVERFLOW -> R.string.bruce_finding_stack
    FindingKind.HEAP -> R.string.bruce_finding_heap
    FindingKind.ABORT -> R.string.bruce_finding_abort
    FindingKind.BROWNOUT -> R.string.bruce_finding_brownout
    FindingKind.RESET_REASON -> R.string.bruce_finding_reset
    FindingKind.REBOOTING -> R.string.bruce_finding_rebooting
}
