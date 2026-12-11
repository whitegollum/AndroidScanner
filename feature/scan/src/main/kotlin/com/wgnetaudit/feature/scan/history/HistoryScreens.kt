// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan.history

import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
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
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.model.history.KnownDevice
import com.wgnetaudit.core.model.history.SessionStatus
import com.wgnetaudit.core.model.history.SessionSummary
import com.wgnetaudit.feature.scan.R
import com.wgnetaudit.feature.scan.findings.AssessmentCard
import com.wgnetaudit.feature.scan.findings.FindingRow
import com.wgnetaudit.feature.scan.findings.color
import com.wgnetaudit.feature.scan.findings.title
import com.wgnetaudit.feature.scan.icon
import com.wgnetaudit.feature.scan.label
import java.text.DateFormat
import java.util.Date

private fun formatDate(millis: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(millis))

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BackScaffold(title: String, onBack: () -> Unit, actions: @Composable () -> Unit = {}, content: @Composable (PaddingValues) -> Unit) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title) },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.scan_back)) }
                },
                actions = { actions() },
            )
        },
        content = content,
    )
}

@Composable
private fun Loading(padding: PaddingValues) {
    Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
}

// --- Historial (FR-REP-01) --------------------------------------------------------------------

@Composable
internal fun HistoryScreenRoute(onBack: () -> Unit, onOpenSession: (Long) -> Unit, onOpenInventory: (String) -> Unit, viewModel: HistoryViewModel = hiltViewModel()) {
    val sessions by viewModel.sessions.collectAsStateWithLifecycle()
    BackScaffold(
        stringResource(R.string.history_title),
        onBack,
        actions = {
            IconButton(onClick = { onOpenInventory(viewModel.networkKey) }) {
                Icon(Icons.Outlined.Devices, contentDescription = stringResource(R.string.inventory_title))
            }
        },
    ) { padding ->
        val list = sessions
        when {
            list == null -> Loading(padding)
            list.isEmpty() -> Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) { Text(stringResource(R.string.history_empty)) }
            else -> LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(list, key = { it.id }) { SessionRow(it) { onOpenSession(it.id) } }
            }
        }
    }
}

@Composable
private fun SessionRow(s: SessionSummary, onClick: () -> Unit) {
    Card(Modifier.fillMaxWidth().clickable(onClick = onClick)) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(s.grade?.name ?: "–", style = MaterialTheme.typography.headlineMedium, color = s.grade?.color() ?: MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.width(16.dp))
            Column(Modifier.weight(1f)) {
                Text(formatDate(s.startedAtMillis), style = MaterialTheme.typography.titleSmall)
                Text(
                    listOfNotNull(
                        statusLabel(s.status),
                        s.score?.let { stringResource(R.string.assess_score, it) },
                        stringResource(R.string.history_devices, s.hostCount),
                    ).joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun statusLabel(status: SessionStatus): String? = when (status) {
    SessionStatus.COMPLETED -> null
    SessionStatus.RUNNING -> stringResource(R.string.history_status_running)
    SessionStatus.CANCELLED -> stringResource(R.string.history_status_cancelled)
    SessionStatus.FAILED -> stringResource(R.string.history_status_failed)
    SessionStatus.INTERRUPTED -> stringResource(R.string.history_status_interrupted)
}

// --- Un escaneo guardado ----------------------------------------------------------------------

@Composable
internal fun SessionScreenRoute(
    onBack: () -> Unit,
    onOpenFinding: (Long, String) -> Unit,
    onOpenHost: (Long, String) -> Unit,
    onCompare: (Long, Long) -> Unit,
    viewModel: SessionViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val export by viewModel.export.collectAsStateWithLifecycle()
    var anonymize by remember { mutableStateOf(true) }
    val pdfLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/pdf")) { uri -> uri?.let { viewModel.exportPdf(it, anonymize) } }
    val jsonLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri -> uri?.let { viewModel.exportJson(it, anonymize) } }

    BackScaffold(state.summary?.let { formatDate(it.startedAtMillis) } ?: stringResource(R.string.history_title), onBack) { padding ->
        val snapshot = state.snapshot
        val assessment = state.assessment
        if (state.loading) {
            Loading(padding)
            return@BackScaffold
        }
        if (snapshot == null) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) { Text(stringResource(R.string.history_no_data)) }
            return@BackScaffold
        }
        LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (assessment != null && snapshot.grade != null) item { AssessmentCard(assessment, onOpenFindings = {}, showFindingsButton = false) }
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    state.previousId?.let { prev ->
                        OutlinedButton(onClick = { onCompare(prev, viewModel.id) }, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.history_compare)) }
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        // Toda la fila es pulsable (área táctil grande) y TalkBack la lee como una casilla.
                        modifier = Modifier.fillMaxWidth().toggleable(value = anonymize, role = Role.Checkbox, onValueChange = { anonymize = it }),
                    ) {
                        Checkbox(checked = anonymize, onCheckedChange = null)
                        Text(stringResource(R.string.export_anonymize), style = MaterialTheme.typography.bodyMedium)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { pdfLauncher.launch("wgnetaudit-${snapshot.startedAtMillis}.pdf") }, modifier = Modifier.weight(1f)) { Text(stringResource(R.string.export_pdf)) }
                        OutlinedButton(onClick = { jsonLauncher.launch("wgnetaudit-${snapshot.startedAtMillis}.json") }, modifier = Modifier.weight(1f)) { Text(stringResource(R.string.export_json)) }
                    }
                }
            }
            val findings = assessment?.findings.orEmpty()
            if (findings.isNotEmpty()) {
                item { SectionTitle(stringResource(R.string.findings_title)) }
                items(findings, key = { "f" + it.key }) { FindingRow(it, snapshot.hosts) { key -> onOpenFinding(viewModel.id, key) } }
            }
            item { SectionTitle(stringResource(R.string.history_devices, snapshot.hosts.size)) }
            items(snapshot.hosts, key = { "h" + it.ip.bits }) { host ->
                Card(Modifier.fillMaxWidth().clickable { onOpenHost(viewModel.id, host.ip.toString()) }) {
                    Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(host.deviceType.icon(), contentDescription = host.deviceType.label())
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text(host.displayName ?: host.ip.toString(), style = MaterialTheme.typography.titleSmall)
                            Text(listOfNotNull(host.ip.toString(), host.vendorModel).joinToString(" · "), style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }
    export?.let { result ->
        AlertDialog(
            onDismissRequest = viewModel::clearExport,
            text = { Text(if (result is ExportResult.Failed) stringResource(R.string.export_failed, result.message) else stringResource(R.string.export_done)) },
            confirmButton = { TextButton(onClick = viewModel::clearExport) { Text(stringResource(R.string.dialog_ok)) } },
        )
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 12.dp).semantics { heading() })
}

// --- Comparación ------------------------------------------------------------------------------

@Composable
internal fun CompareScreenRoute(onBack: () -> Unit, viewModel: CompareViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    BackScaffold(stringResource(R.string.compare_title), onBack) { padding ->
        val diff = state.diff
        if (state.loading) {
            Loading(padding)
            return@BackScaffold
        }
        if (diff == null) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) { Text(stringResource(R.string.history_no_data)) }
            return@BackScaffold
        }
        LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            item {
                Text(
                    stringResource(R.string.compare_between, state.before?.let { formatDate(it.startedAtMillis) }.orEmpty(), state.after?.let { formatDate(it.startedAtMillis) }.orEmpty()),
                    style = MaterialTheme.typography.bodyMedium,
                )
                val before = diff.scoreBefore
                val after = diff.scoreAfter
                if (before != null && after != null) {
                    Text(stringResource(R.string.compare_score, before, after), style = MaterialTheme.typography.titleMedium)
                }
                if (diff.isEmpty) Text(stringResource(R.string.compare_no_changes), modifier = Modifier.padding(top = 8.dp))
            }
            diffSection(R.string.compare_new_devices, diff.newHosts.map { it.displayName ?: it.ip.toString() })
            diffSection(R.string.compare_gone_devices, diff.goneHosts.map { it.displayName ?: it.ip.toString() })
            diffSection(
                R.string.compare_ports,
                diff.portChanges.map { c ->
                    (c.host.displayName ?: c.host.ip.toString()) + ": " +
                        (c.opened.map { "+$it" } + c.closed.map { "−$it" }).joinToString(", ")
                },
            )
            item { DiffFindings(R.string.compare_new_findings, diff.newFindings.map { it }) }
            item { DiffFindings(R.string.compare_resolved_findings, diff.resolvedFindings.map { it }) }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.diffSection(title: Int, lines: List<String>) {
    if (lines.isEmpty()) return
    item { SectionTitle(stringResource(title)) }
    items(lines) { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
}

@Composable
private fun DiffFindings(title: Int, findings: List<com.wgnetaudit.core.model.audit.Finding>) {
    if (findings.isEmpty()) return
    Column {
        SectionTitle(stringResource(title))
        findings.forEach { Text("• " + it.title(), style = MaterialTheme.typography.bodyMedium) }
    }
}

// --- Inventario (FR-DISC-06) ------------------------------------------------------------------

@Composable
internal fun InventoryScreenRoute(onBack: () -> Unit, viewModel: InventoryViewModel = hiltViewModel()) {
    val devices by viewModel.devices.collectAsStateWithLifecycle()
    var renaming by remember { mutableStateOf<KnownDevice?>(null) }
    var waking by remember { mutableStateOf<KnownDevice?>(null) }
    val context = androidx.compose.ui.platform.LocalContext.current
    val wakeMessages = com.wgnetaudit.feature.scan.WakeResult.entries.associateWith { com.wgnetaudit.feature.scan.wakeResultText(it) }
    BackScaffold(stringResource(R.string.inventory_title), onBack) { padding ->
        val list = devices
        when {
            list == null -> Loading(padding)
            list.isEmpty() -> Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) { Text(stringResource(R.string.inventory_empty)) }
            else -> LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item { Text(stringResource(R.string.inventory_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                items(list, key = { it.identity }) { d ->
                    Card(Modifier.fillMaxWidth()) {
                        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(d.deviceType.icon(), contentDescription = d.deviceType.label())
                            Spacer(Modifier.width(12.dp))
                            Column(Modifier.weight(1f).clickable { renaming = d }) {
                                Text(d.label ?: d.lastName ?: d.lastIp ?: d.identity, style = MaterialTheme.typography.titleSmall)
                                Text(
                                    listOfNotNull(d.lastIp, stringResource(R.string.inventory_last_seen, formatDate(d.lastSeenMillis))).joinToString(" · "),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (d.identity != "self" && d.identity != "gateway") {
                                androidx.compose.material3.IconButton(onClick = { waking = d }) {
                                    Icon(androidx.compose.material.icons.Icons.Outlined.PowerSettingsNew, contentDescription = stringResource(R.string.wol_action))
                                }
                            }
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier.toggleable(value = d.trusted, role = Role.Switch, onValueChange = { viewModel.setTrusted(d.identity, it) }),
                            ) {
                                Switch(checked = d.trusted, onCheckedChange = null)
                                Text(stringResource(R.string.inventory_trusted), style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }
        }
    }
    waking?.let { device ->
        com.wgnetaudit.feature.scan.WakeOnLanDialog(
            name = device.label ?: device.lastName ?: device.lastIp ?: device.identity,
            initialMac = device.lastMac ?: device.identity.removePrefix("mac:").takeIf { device.identity.startsWith("mac:") },
            onDismiss = { waking = null },
            onWake = { mac ->
                waking = null
                viewModel.wake(device.identity, mac) {
                    android.widget.Toast.makeText(context, wakeMessages.getValue(it), android.widget.Toast.LENGTH_LONG).show()
                }
            },
        )
    }
    renaming?.let { device ->
        var name by remember(device.identity) { mutableStateOf(device.label ?: device.lastName.orEmpty()) }
        AlertDialog(
            onDismissRequest = { renaming = null },
            title = { Text(stringResource(R.string.inventory_rename)) },
            text = { OutlinedTextField(value = name, onValueChange = { name = it.take(60) }, singleLine = true) },
            confirmButton = { TextButton(onClick = { viewModel.rename(device.identity, name); renaming = null }) { Text(stringResource(R.string.dialog_save)) } },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text(stringResource(R.string.finding_accept_cancel)) } },
        )
    }
}
