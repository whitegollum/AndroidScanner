// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.bruce

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.wgnetaudit.interact.bruce.BruceSettings

/** Ajustes de la consola (SPEC-002 §6.5). Se guardan al momento. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun BruceSettingsSheet(settings: BruceSettings, actions: BruceActions, onDismiss: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        BruceSettingsContent(settings, actions)
    }
}

@Composable
internal fun BruceSettingsContent(settings: BruceSettings, actions: BruceActions) {
    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(stringResource(R.string.bruce_settings), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })

        Section(stringResource(R.string.bruce_settings_baud), stringResource(R.string.bruce_settings_baud_note)) {
            BruceSettings.BAUD_RATES.forEach { baud ->
                FilterChip(selected = settings.baudRate == baud, onClick = { actions.onBaudRate(baud) }, label = { Text(baud.toString()) })
            }
        }
        Section(stringResource(R.string.bruce_line_ending), null) {
            FilterChip(selected = !settings.crlf, onClick = { actions.onCrlf(false) }, label = { Text("LF") })
            FilterChip(selected = settings.crlf, onClick = { actions.onCrlf(true) }, label = { Text("CRLF") })
        }
        Section(stringResource(R.string.bruce_settings_buffer), stringResource(R.string.bruce_settings_buffer_note)) {
            BruceSettings.BUFFER_LINES.forEach { lines ->
                FilterChip(selected = settings.maxLines == lines, onClick = { actions.onMaxLines(lines) }, label = { Text(lines.toString()) })
            }
        }
        SwitchRow(stringResource(R.string.bruce_local_echo), stringResource(R.string.bruce_settings_echo_note), settings.localEcho, actions.onLocalEcho)
        SwitchRow(stringResource(R.string.bruce_settings_autoconnect), stringResource(R.string.bruce_settings_autoconnect_note), settings.autoConnect, actions.onAutoConnect)

        Text(stringResource(R.string.bruce_settings_diag_section), style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
        SwitchRow(stringResource(R.string.bruce_settings_diag), stringResource(R.string.bruce_settings_diag_note), settings.diagnostics, actions.onDiagnostics)
        SwitchRow(stringResource(R.string.bruce_settings_mirror_dump), stringResource(R.string.bruce_settings_mirror_dump_note), settings.mirrorDump, actions.onMirrorDump)
        Section(stringResource(R.string.bruce_settings_mirror_delay), stringResource(R.string.bruce_settings_mirror_delay_note)) {
            BruceSettings.START_DELAYS.forEach { ms ->
                FilterChip(
                    selected = settings.mirrorStartDelayMs == ms,
                    onClick = { actions.onMirrorDelay(ms) },
                    enabled = settings.mirrorDump,
                    label = { Text(if (ms == 0) "0" else "%.1f s".format(ms / 1000f)) },
                )
            }
        }
    }
}

@Composable
private fun Section(title: String, note: String?, chips: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) { chips() }
        note?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
}

/** Fila entera pulsable, con el interruptor como indicador: un solo objetivo táctil para TalkBack. */
@Composable
private fun SwitchRow(title: String, note: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().toggleable(value = checked, role = Role.Switch, onValueChange = onChange).padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = null)
    }
}
