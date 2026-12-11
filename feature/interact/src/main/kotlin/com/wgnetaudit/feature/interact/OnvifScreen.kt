// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.Videocam
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.ui.component.InfoRow
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.interact.onvif.OnvifClient
import com.wgnetaudit.interact.onvif.OnvifProfile
import com.wgnetaudit.interact.onvif.OnvifReport
import com.wgnetaudit.interact.onvif.OnvifStream
import kotlin.math.abs

data class OnvifActions(
    val onBack: () -> Unit = {},
    val onInspect: (user: String, password: String) -> Unit = { _, _ -> },
    val onCancel: () -> Unit = {},
    val onWatch: (OnvifStream) -> Unit = {},
)

@Composable
internal fun OnvifScreenRoute(onBack: () -> Unit, onNavigate: (Any) -> Unit, viewModel: OnvifViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val host = viewModel.target.host.toString()
    OnvifScreen(
        viewModel.target,
        state,
        OnvifActions(onBack, viewModel::inspect, viewModel::cancel) { s -> onNavigate(RtspRoute(host, s.port, s.path)) },
    )
}

@Composable
internal fun OnvifScreen(target: Target, state: OnvifUiState, actions: OnvifActions) {
    var user by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    ClientScaffold(stringResource(R.string.onvif_title), target, actions.onBack, state.busy) {
        state.error?.let { item { ErrorNotice(it) } }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(user, { user = it }, label = { Text(stringResource(R.string.interact_user_optional)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    password,
                    { password = it },
                    label = { Text(stringResource(R.string.interact_password)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(stringResource(R.string.interact_credentials_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { actions.onInspect(user, password) }, enabled = !state.busy) { Text(stringResource(R.string.onvif_inspect)) }
                    if (state.busy) OutlinedButton(onClick = actions.onCancel) { Text(stringResource(R.string.interact_cancel)) }
                }
                state.step?.let { Text(stepLabel(it), style = MaterialTheme.typography.bodySmall) }
            }
        }
        state.report?.let { report ->
            if (report.infoWithoutCredentials) {
                item {
                    Notice(NoticeKind.WARNING, Icons.Outlined.LockOpen, stringResource(R.string.onvif_open_title), stringResource(R.string.onvif_open_body))
                }
            }
            if (report.authRequired) {
                item {
                    Notice(
                        NoticeKind.INFO,
                        Icons.Outlined.Key,
                        stringResource(R.string.onvif_auth_title),
                        stringResource(if (state.withCredentials) R.string.onvif_auth_wrong else R.string.onvif_auth_body),
                    )
                }
            }
            item { DeviceCard(report) }
            item { ProfilesCard(report, actions.onWatch) }
        }
    }
}

@Composable
private fun stepLabel(step: OnvifClient.Step): String = stringResource(
    when (step) {
        OnvifClient.Step.DISCOVERY -> R.string.onvif_step_discovery
        OnvifClient.Step.DEVICE -> R.string.onvif_step_device
        OnvifClient.Step.PROFILES -> R.string.onvif_step_profiles
    },
)

@Composable
private fun DeviceCard(report: OnvifReport) {
    SectionCard(stringResource(R.string.onvif_device), icon = Icons.Outlined.Info) {
        InfoRow(stringResource(R.string.onvif_endpoint), report.endpoint.toString(), monospace = true)
        InfoRow(
            stringResource(R.string.onvif_found_by),
            stringResource(if (report.discovered) R.string.onvif_found_discovery else R.string.onvif_found_path),
        )
        report.scope("name")?.let { InfoRow(stringResource(R.string.onvif_name), it) }
        report.scope("hardware")?.let { InfoRow(stringResource(R.string.onvif_hardware), it) }
        report.info?.let { info ->
            info.manufacturer?.let { InfoRow(stringResource(R.string.onvif_manufacturer), it) }
            info.model?.let { InfoRow(stringResource(R.string.onvif_model), it) }
            info.firmware?.let { InfoRow(stringResource(R.string.onvif_firmware), it, monospace = true) }
            info.serial?.let { InfoRow(stringResource(R.string.onvif_serial), it, monospace = true) }
        }
        report.clockSkewSeconds?.let { skew ->
            InfoRow(stringResource(R.string.onvif_clock), stringResource(R.string.onvif_clock_value, skew))
            if (abs(skew) > MAX_SKEW_SECONDS) {
                Row {
                    Icon(Icons.Outlined.Schedule, contentDescription = null, modifier = Modifier.padding(end = 4.dp))
                    Text(stringResource(R.string.onvif_clock_warning), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun ProfilesCard(report: OnvifReport, onWatch: (OnvifStream) -> Unit) {
    SectionCard(stringResource(R.string.onvif_profiles), icon = Icons.Outlined.Videocam) {
        if (report.profiles.isEmpty()) Text(stringResource(R.string.onvif_profiles_none), style = MaterialTheme.typography.bodyMedium)
        report.profiles.forEach { ProfileRow(it, onWatch) }
    }
}

@Composable
private fun ProfileRow(p: OnvifProfile, onWatch: (OnvifStream) -> Unit) {
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(p.name ?: p.token, style = MaterialTheme.typography.titleSmall)
        val video = listOfNotNull(p.encoding, if (p.width != null && p.height != null) "${p.width}×${p.height}" else null)
        if (video.isNotEmpty()) Text(video.joinToString(" · "), style = MaterialTheme.typography.bodySmall)
        val stream = p.stream
        if (stream == null) {
            Text(stringResource(R.string.onvif_no_stream), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        } else {
            Text(stream.display, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            OutlinedButton(onClick = { onWatch(stream) }) {
                Icon(Icons.Outlined.PlayArrow, contentDescription = null)
                Text(stringResource(R.string.onvif_watch), modifier = Modifier.padding(start = 4.dp))
            }
        }
    }
}

private const val MAX_SKEW_SECONDS = 300L
