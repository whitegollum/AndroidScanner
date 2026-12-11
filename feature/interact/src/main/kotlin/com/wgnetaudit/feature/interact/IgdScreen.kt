// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.SettingsEthernet
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.ui.component.InfoRow
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.interact.upnp.IgdReport
import com.wgnetaudit.interact.upnp.PortMapping

data class IgdActions(val onBack: () -> Unit = {}, val onRefresh: () -> Unit = {})

@Composable
internal fun IgdScreenRoute(onBack: () -> Unit, viewModel: IgdViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    IgdScreen(viewModel.target, state, IgdActions(onBack, viewModel::refresh))
}

@Composable
internal fun IgdScreen(target: Target, state: IgdUiState, actions: IgdActions) {
    ClientScaffold(stringResource(R.string.igd_title), target, actions.onBack, state.busy) {
        state.error?.let { item { ErrorNotice(it) } }
        state.progress?.takeIf { it > 0 }?.let { item { Text(stringResource(R.string.igd_progress, it), style = MaterialTheme.typography.bodySmall) } }
        if (state.notFound) {
            item {
                Notice(NoticeKind.INFO, Icons.Outlined.CheckCircle, stringResource(R.string.igd_none_title), stringResource(R.string.igd_none_body))
            }
        }
        state.report?.let { report ->
            item {
                Notice(NoticeKind.WARNING, Icons.Outlined.WarningAmber, stringResource(R.string.igd_active_title), stringResource(R.string.igd_active_body))
            }
            item { RouterCard(report) }
            item { MappingsCard(report) }
        }
        item {
            OutlinedButton(onClick = actions.onRefresh, enabled = !state.busy) { Text(stringResource(R.string.igd_refresh)) }
        }
    }
}

@Composable
private fun RouterCard(report: IgdReport) {
    val d = report.device
    SectionCard(stringResource(R.string.igd_router), icon = Icons.Outlined.Router) {
        d.friendlyName?.let { InfoRow(stringResource(R.string.igd_name), it) }
        listOfNotNull(d.manufacturer, d.modelName, d.modelNumber).joinToString(" ").ifBlank { null }?.let {
            InfoRow(stringResource(R.string.igd_model), it)
        }
        d.server?.let { InfoRow(stringResource(R.string.igd_server), it, monospace = true) }
        report.externalIp?.let { InfoRow(stringResource(R.string.igd_external_ip), it, monospace = true) }
        report.connectionStatus?.let { InfoRow(stringResource(R.string.igd_status), it) }
        report.uptimeSeconds?.let { InfoRow(stringResource(R.string.igd_uptime), formatDuration(it)) }
        d.connection?.let { InfoRow(stringResource(R.string.igd_service), it.type.substringAfter(":service:"), monospace = true) }
    }
}

@Composable
private fun MappingsCard(report: IgdReport) {
    SectionCard(stringResource(R.string.igd_mappings_count, report.mappings.size), icon = Icons.Outlined.SettingsEthernet) {
        report.mappingsError?.let {
            Text(stringResource(R.string.igd_mappings_error, describe(it)), style = MaterialTheme.typography.bodyMedium)
        }
        if (report.mappings.isEmpty() && report.mappingsError == null) {
            Text(stringResource(R.string.igd_mappings_none), style = MaterialTheme.typography.bodyMedium)
        }
        report.mappings.forEach { MappingRow(it) }
        if (report.truncated) {
            Text(stringResource(R.string.igd_mappings_truncated), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun MappingRow(m: PortMapping) {
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(
            stringResource(R.string.igd_mapping, m.protocol, m.externalPort, m.internalClient, m.internalPort),
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
        )
        val details = listOfNotNull(
            m.description?.takeIf { it.isNotBlank() },
            m.remoteHost?.let { stringResource(R.string.igd_mapping_remote, it) },
            if (m.permanent) stringResource(R.string.igd_mapping_permanent) else stringResource(R.string.igd_mapping_lease, formatDuration(m.leaseSeconds)),
            stringResource(R.string.igd_mapping_disabled).takeIf { !m.enabled },
        )
        Text(details.joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (m.sensitive && m.enabled) {
            Text(
                "⚠ " + stringResource(R.string.igd_mapping_sensitive),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}

/** 3725 → "1 h 2 min". */
@Composable
internal fun formatDuration(seconds: Long): String {
    val d = seconds / SECONDS_PER_DAY
    val h = seconds % SECONDS_PER_DAY / SECONDS_PER_HOUR
    val m = seconds % SECONDS_PER_HOUR / SECONDS_PER_MINUTE
    return when {
        d > 0 -> stringResource(R.string.duration_days, d, h)
        h > 0 -> stringResource(R.string.duration_hours, h, m)
        m > 0 -> stringResource(R.string.duration_minutes, m)
        else -> stringResource(R.string.duration_seconds, seconds)
    }
}

private const val SECONDS_PER_MINUTE = 60L
private const val SECONDS_PER_HOUR = 3600L
private const val SECONDS_PER_DAY = 86_400L
