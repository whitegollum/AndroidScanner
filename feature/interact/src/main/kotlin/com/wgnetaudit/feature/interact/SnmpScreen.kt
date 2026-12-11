// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AccountTree
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.interact.snmp.SnmpMib

data class SnmpActions(
    val onBack: () -> Unit = {},
    val onReadSystem: (v2c: Boolean, community: String) -> Unit = { _, _ -> },
    val onWalk: (v2c: Boolean, community: String, oid: String) -> Unit = { _, _, _ -> },
    val onCancel: () -> Unit = {},
)

@Composable
internal fun SnmpScreenRoute(onBack: () -> Unit, viewModel: SnmpViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    SnmpScreen(viewModel.target, state, SnmpActions(onBack, viewModel::readSystem, viewModel::walk, viewModel::cancel))
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun SnmpScreen(target: Target, state: SnmpUiState, actions: SnmpActions) {
    var v2c by rememberSaveable { mutableStateOf(true) }
    var community by rememberSaveable { mutableStateOf("public") }
    var oid by rememberSaveable { mutableStateOf(SnmpMib.SUBTREES.first().oid) }
    ClientScaffold(stringResource(R.string.snmp_title), target, actions.onBack, state.busy) {
        state.error?.let { item { ErrorNotice(it) } }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    SegmentedButton(selected = v2c, onClick = { v2c = true }, shape = SegmentedButtonDefaults.itemShape(0, 2)) { Text("v2c") }
                    SegmentedButton(selected = !v2c, onClick = { v2c = false }, shape = SegmentedButtonDefaults.itemShape(1, 2)) { Text("v1") }
                }
                OutlinedTextField(community, { community = it }, label = { Text(stringResource(R.string.snmp_community)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Text(stringResource(R.string.snmp_readonly), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Button(onClick = { actions.onReadSystem(v2c, community) }, enabled = !state.busy) { Text(stringResource(R.string.snmp_read_system)) }
            }
        }
        state.system?.let { rows ->
            item {
                SectionCard(stringResource(R.string.snmp_system), icon = Icons.Outlined.Dns) {
                    if (rows.isEmpty()) Text(stringResource(R.string.snmp_no_values))
                    rows.forEach { ValueRow(it) }
                }
            }
        }
        item {
            SectionCard(stringResource(R.string.snmp_walk), icon = Icons.Outlined.AccountTree) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SnmpMib.SUBTREES.forEach { s ->
                        FilterChip(selected = oid == s.oid, onClick = { oid = s.oid }, label = { Text(subtreeLabel(s.id)) })
                    }
                }
                OutlinedTextField(
                    oid,
                    { oid = it },
                    label = { Text(stringResource(R.string.snmp_oid)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { actions.onWalk(v2c, community, oid) }, enabled = !state.busy) { Text(stringResource(R.string.snmp_walk_start)) }
                    if (state.progress != null) OutlinedButton(onClick = actions.onCancel) { Text(stringResource(R.string.interact_cancel)) }
                }
                state.progress?.let { Text(stringResource(R.string.snmp_walk_progress, it), style = MaterialTheme.typography.bodySmall) }
            }
        }
        state.walk?.let { walk ->
            item {
                Text(
                    stringResource(if (walk.truncated) R.string.snmp_walk_truncated else R.string.snmp_walk_count, walk.rows.size, walk.root),
                    style = MaterialTheme.typography.titleSmall,
                )
            }
            if (walk.rows.isEmpty()) item { Text(stringResource(R.string.snmp_no_values)) }
            items(walk.rows.size) { i -> ValueRow(walk.rows[i]) }
        }
    }
}

@Composable
private fun ValueRow(row: SnmpRow) {
    Column(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Text(row.name, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, fontFamily = FontFamily.Monospace)
        Text(row.value, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun subtreeLabel(id: String): String = stringResource(
    when (id) {
        "system" -> R.string.snmp_tree_system
        "interfaces" -> R.string.snmp_tree_interfaces
        "mac" -> R.string.snmp_tree_mac
        "ip" -> R.string.snmp_tree_ip
        "routes" -> R.string.snmp_tree_routes
        "arp" -> R.string.snmp_tree_arp
        "processes" -> R.string.snmp_tree_processes
        "software" -> R.string.snmp_tree_software
        "storage" -> R.string.snmp_tree_storage
        else -> R.string.snmp_tree_mib2
    },
)
