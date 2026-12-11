// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan.findings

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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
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
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.model.audit.Assessment
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.feature.scan.R

// --- Nota de la red (para la pantalla de escaneo) ---------------------------------------------

/** Tarjeta de resultado: nota A–F, puntuación y recuento por gravedad (FR-RISK-03). */
@Composable
internal fun AssessmentCard(assessment: Assessment, onOpenFindings: () -> Unit, showFindingsButton: Boolean = true) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            val gradeDescription = stringResource(R.string.assess_grade_a11y, assessment.grade.name, assessment.score)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                // TalkBack lee "Nota B, 82 sobre 100" en lugar de la letra suelta.
                modifier = Modifier.clearAndSetSemantics { contentDescription = gradeDescription },
            ) {
                Box(Modifier.size(72.dp), contentAlignment = Alignment.Center) {
                    Text(
                        assessment.grade.name,
                        style = MaterialTheme.typography.displayMedium,
                        color = assessment.grade.color(),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(stringResource(R.string.assess_title), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
                    Text(stringResource(R.string.assess_score, assessment.score), style = MaterialTheme.typography.bodyLarge)
                }
            }
            val counts = FindingSeverity.entries.filter { it != FindingSeverity.INFO }.map { it to assessment.count(it) }.filter { it.second > 0 }
            if (counts.isEmpty()) {
                Text(stringResource(R.string.assess_clean), style = MaterialTheme.typography.bodyMedium)
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    counts.forEach { (sev, n) ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(sev.icon(), contentDescription = null, tint = sev.color(), modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("$n ${sev.label()}", style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            }
            if (showFindingsButton && assessment.findings.isNotEmpty()) {
                Button(onClick = onOpenFindings, modifier = Modifier.fillMaxWidth()) {
                    Text(pluralStringResource(R.plurals.assess_open_findings, assessment.findings.size, assessment.findings.size))
                }
            }
        }
    }
}

// --- Lista de hallazgos -----------------------------------------------------------------------

@Composable
internal fun FindingsScreenRoute(onBack: () -> Unit, onOpenFinding: (String) -> Unit, viewModel: FindingsViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    FindingsScreen(state, onBack, onOpenFinding)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun FindingsScreen(state: FindingsUiState, onBack: () -> Unit, onOpenFinding: (String) -> Unit) {
    Scaffold(topBar = { BackTopBar(stringResource(R.string.findings_title), onBack) }) { padding ->
        val assessment = state.assessment
        if (assessment == null || assessment.findings.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                Text(stringResource(R.string.assess_clean), modifier = Modifier.padding(24.dp))
            }
            return@Scaffold
        }
        val (open, accepted) = assessment.findings.partition { !it.accepted }
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(open, key = { it.key }) { FindingRow(it, state.hosts, onOpenFinding) }
            if (accepted.isNotEmpty()) {
                item {
                    Text(
                        stringResource(R.string.findings_accepted_section),
                        style = MaterialTheme.typography.titleSmall,
                        modifier = Modifier.padding(top = 16.dp).semantics { heading() },
                    )
                }
                items(accepted, key = { it.key }) { FindingRow(it, state.hosts, onOpenFinding) }
            }
        }
    }
}

@Composable
internal fun FindingRow(finding: Finding, hosts: List<Host>, onOpen: (String) -> Unit) {
    Card(Modifier.fillMaxWidth().clickable { onOpen(finding.key) }) {
        Row(Modifier.padding(16.dp)) {
            Icon(
                if (finding.accepted) Icons.Outlined.CheckCircle else finding.severity.icon(),
                contentDescription = null,
                tint = if (finding.accepted) MaterialTheme.colorScheme.onSurfaceVariant else finding.severity.color(),
            )
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(finding.title(), style = MaterialTheme.typography.titleSmall)
                Text(
                    listOfNotNull(
                        if (finding.accepted) stringResource(R.string.finding_accepted_label) else finding.severity.label(),
                        affectedLabel(finding, hosts),
                    ).joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun affectedLabel(finding: Finding, hosts: List<Host>): String? {
    val ip = finding.hostIp ?: return if (finding.ruleId.startsWith("wifi_")) stringResource(R.string.finding_scope_wifi) else stringResource(R.string.finding_scope_network)
    val host = hosts.firstOrNull { it.ip == ip }
    val name = host?.displayName ?: ip.toString()
    return listOfNotNull(name, finding.port?.let { p -> "$p/${finding.protocol?.name?.lowercase() ?: "tcp"}" }).joinToString(" ")
}

// --- Detalle de un hallazgo -------------------------------------------------------------------

@Composable
internal fun FindingDetailScreenRoute(onBack: () -> Unit, viewModel: FindingDetailViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    FindingDetailScreen(state, onBack, viewModel::accept, viewModel::revoke)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun FindingDetailScreen(state: FindingDetailUiState, onBack: () -> Unit, onAccept: (String) -> Unit, onRevoke: () -> Unit) {
    var accepting by remember { mutableStateOf(false) }
    Scaffold(topBar = { BackTopBar(stringResource(R.string.finding_title), onBack) }) { padding ->
        val finding = state.finding
        if (finding == null) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                Text(stringResource(R.string.finding_gone))
            }
            return@Scaffold
        }
        val uriHandler = LocalUriHandler.current
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(finding.severity.icon(), contentDescription = null, tint = finding.severity.color())
                    Spacer(Modifier.width(8.dp))
                    Text(
                        listOfNotNull(
                            finding.severity.label(),
                            stringResource(R.string.finding_confidence_low).takeIf { finding.confidence != Confidence.HIGH },
                        ).joinToString(" · "),
                        style = MaterialTheme.typography.labelLarge,
                        color = finding.severity.color(),
                    )
                }
                Text(finding.title(), style = MaterialTheme.typography.headlineSmall, modifier = Modifier.padding(top = 4.dp))
                affectedLabel(finding, listOfNotNull(state.host))?.let {
                    Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            item { SectionCard(stringResource(R.string.finding_what)) { Text(finding.text { it.what }) } }
            item { SectionCard(stringResource(R.string.finding_impact)) { Text(finding.text { it.impact }) } }
            item { SectionCard(stringResource(R.string.finding_fix)) { Text(finding.text { it.fix }) } }
            if (finding.cves.isNotEmpty() || finding.cwes.isNotEmpty()) {
                item {
                    SectionCard(stringResource(R.string.finding_refs)) {
                        finding.cves.take(MAX_REFS).forEach { id ->
                            Text(
                                id,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.clickable { uriHandler.openUri("https://nvd.nist.gov/vuln/detail/$id") },
                            )
                        }
                        if (finding.cwes.isNotEmpty()) Text(finding.cwes.joinToString(", "), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            finding.evidence?.let { evidence ->
                item {
                    SectionCard(stringResource(R.string.finding_evidence)) {
                        Text(evidence.take(MAX_EVIDENCE), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            item {
                if (finding.accepted) {
                    Text(stringResource(R.string.finding_accepted_reason, finding.acceptedReason.orEmpty()), style = MaterialTheme.typography.bodyMedium)
                    OutlinedButton(onClick = onRevoke, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
                        Text(stringResource(R.string.finding_revoke))
                    }
                } else {
                    OutlinedButton(onClick = { accepting = true }, modifier = Modifier.fillMaxWidth()) {
                        Text(stringResource(R.string.finding_accept))
                    }
                    Text(
                        stringResource(R.string.finding_accept_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
            }
        }
    }
    if (accepting) {
        AcceptRiskDialog(onDismiss = { accepting = false }, onConfirm = { onAccept(it); accepting = false })
    }
}

@Composable
private fun AcceptRiskDialog(onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var reason by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.finding_accept_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.finding_accept_body))
                OutlinedTextField(value = reason, onValueChange = { reason = it.take(MAX_REASON) }, label = { Text(stringResource(R.string.finding_accept_reason)) })
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(reason) }, enabled = reason.isNotBlank()) { Text(stringResource(R.string.finding_accept_confirm)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.finding_accept_cancel)) } },
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BackTopBar(title: String, onBack: () -> Unit) {
    TopAppBar(
        title = { Text(title) },
        navigationIcon = {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.scan_back))
            }
        },
    )
}

private const val MAX_REFS = 20
private const val MAX_EVIDENCE = 1500
private const val MAX_REASON = 200
