// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.DeleteForever
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.navigation.NavGraphBuilder
import androidx.navigation.compose.composable
import com.wgnetaudit.core.model.settings.ScanSettings
import com.wgnetaudit.core.model.settings.SecretSettings
import com.wgnetaudit.core.model.settings.UserSettings
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.scan.discovery.TimingProfile
import com.wgnetaudit.scan.ports.PortSelection
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import javax.inject.Inject

@Serializable
data object SettingsRoute

fun NavGraphBuilder.settingsScreen(onBack: () -> Unit) {
    composable<SettingsRoute> { SettingsScreenRoute(onBack) }
}

data class SettingsUiState(val scan: ScanSettings = ScanSettings(), val hasNvdApiKey: Boolean = false)

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val settings: UserSettings,
    private val secrets: SecretSettings,
) : ViewModel() {
    val state: StateFlow<SettingsUiState> = combine(settings.scan, secrets.hasNvdApiKey) { s, k -> SettingsUiState(s, k) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), SettingsUiState())

    fun setPorts(value: PortSelection) = change { it.copy(ports = value.name) }
    fun setProfile(value: TimingProfile) = change { it.copy(profile = value.name) }
    fun setSnmp(enabled: Boolean) = change { it.copy(snmpPublic = enabled) }
    fun setChecks(enabled: Boolean) = change { it.copy(deviceChecks = enabled) }

    fun saveNvdKey(key: String) {
        viewModelScope.launch { secrets.setNvdApiKey(key) }
    }

    fun clearData() {
        viewModelScope.launch { settings.clearAllData() }
    }

    private fun change(block: (ScanSettings) -> ScanSettings) {
        viewModelScope.launch { settings.update(block) }
    }
}

@Composable
internal fun SettingsScreenRoute(onBack: () -> Unit, viewModel: SettingsViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    SettingsScreen(
        state = state,
        onBack = onBack,
        onPorts = viewModel::setPorts,
        onProfile = viewModel::setProfile,
        onSnmp = viewModel::setSnmp,
        onChecks = viewModel::setChecks,
        onSaveNvdKey = viewModel::saveNvdKey,
        onClearData = viewModel::clearData,
    )
}

/** Ajustes (SPEC-001 FR-UX-01): perfil, puertos, SNMP (FR-PORT-06), clave NVD (FR-VULN-04) y borrar datos. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    state: SettingsUiState,
    onBack: () -> Unit,
    onPorts: (PortSelection) -> Unit,
    onProfile: (TimingProfile) -> Unit,
    onSnmp: (Boolean) -> Unit,
    onSaveNvdKey: (String) -> Unit,
    onClearData: () -> Unit,
    onChecks: (Boolean) -> Unit = {},
) {
    var editingKey by remember { mutableStateOf(false) }
    var confirmClear by remember { mutableStateOf(false) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.settings_back)) }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                SectionCard(stringResource(R.string.settings_scan), icon = Icons.Outlined.Tune) {
                    Text(stringResource(R.string.settings_ports), style = MaterialTheme.typography.labelLarge)
                    Choice(
                        options = listOf(PortSelection.QUICK to R.string.settings_ports_quick, PortSelection.STANDARD to R.string.settings_ports_standard),
                        selected = runCatching { PortSelection.valueOf(state.scan.ports) }.getOrDefault(PortSelection.QUICK),
                        onSelect = onPorts,
                    )
                    Text(stringResource(R.string.settings_speed), style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 8.dp))
                    val profile = runCatching { TimingProfile.valueOf(state.scan.profile) }.getOrDefault(TimingProfile.NORMAL)
                    Choice(
                        options = listOf(TimingProfile.STEALTH to R.string.settings_speed_stealth, TimingProfile.NORMAL to R.string.settings_speed_normal, TimingProfile.AGGRESSIVE to R.string.settings_speed_fast),
                        selected = profile,
                        onSelect = onProfile,
                    )
                    Text(
                        stringResource(
                            when (profile) {
                                TimingProfile.STEALTH -> R.string.settings_speed_stealth_hint
                                TimingProfile.NORMAL -> R.string.settings_speed_normal_hint
                                TimingProfile.AGGRESSIVE -> R.string.settings_speed_fast_hint
                            },
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
                            .toggleable(value = state.scan.snmpPublic, role = Role.Switch, onValueChange = onSnmp),
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(stringResource(R.string.settings_snmp), style = MaterialTheme.typography.bodyLarge)
                            Text(stringResource(R.string.settings_snmp_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Switch(checked = state.scan.snmpPublic, onCheckedChange = null)
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
                            .toggleable(value = state.scan.deviceChecks, role = Role.Switch, onValueChange = onChecks),
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(stringResource(R.string.settings_checks), style = MaterialTheme.typography.bodyLarge)
                            Text(stringResource(R.string.settings_checks_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Switch(checked = state.scan.deviceChecks, onCheckedChange = null)
                    }
                }
            }
            item {
                SectionCard(stringResource(R.string.settings_nvd), icon = Icons.Outlined.Key) {
                    Text(stringResource(if (state.hasNvdApiKey) R.string.settings_nvd_configured else R.string.settings_nvd_missing))
                    TextButton(onClick = { editingKey = true }) { Text(stringResource(R.string.settings_nvd_edit)) }
                }
            }
            item {
                SectionCard(stringResource(R.string.settings_data), icon = Icons.Outlined.DeleteForever) {
                    Text(stringResource(R.string.settings_data_hint), style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { confirmClear = true }, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.settings_data_clear)) }
                }
            }
        }
    }
    if (editingKey) {
        var value by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { editingKey = false },
            title = { Text(stringResource(R.string.settings_nvd)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.settings_nvd_body))
                    OutlinedTextField(
                        value = value,
                        onValueChange = { value = it.trim() },
                        singleLine = true,
                        label = { Text(stringResource(R.string.settings_nvd_label)) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                    )
                }
            },
            confirmButton = { TextButton(onClick = { onSaveNvdKey(value); editingKey = false }) { Text(stringResource(R.string.settings_save)) } },
            dismissButton = { TextButton(onClick = { editingKey = false }) { Text(stringResource(R.string.settings_cancel)) } },
        )
    }
    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text(stringResource(R.string.settings_data_clear)) },
            text = { Text(stringResource(R.string.settings_data_confirm)) },
            confirmButton = { TextButton(onClick = { onClearData(); confirmClear = false }) { Text(stringResource(R.string.settings_data_confirm_yes)) } },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text(stringResource(R.string.settings_cancel)) } },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun <T> Choice(options: List<Pair<T, Int>>, selected: T, onSelect: (T) -> Unit) {
    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
        options.forEachIndexed { index, (value, label) ->
            SegmentedButton(
                selected = selected == value,
                onClick = { onSelect(value) },
                shape = SegmentedButtonDefaults.itemShape(index, options.size),
            ) { Text(stringResource(label)) }
        }
    }
}
