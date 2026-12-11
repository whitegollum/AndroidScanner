// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material.icons.outlined.RadioButtonUnchecked
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.audit.Assessment
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.feature.scan.findings.AssessmentCard
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.HostName
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.scan.engine.DiscoveryPhase
import com.wgnetaudit.scan.engine.ScanRequest
import com.wgnetaudit.scan.engine.ScanState
import com.wgnetaudit.scan.engine.ScanStatus

@Composable
internal fun ScanScreenRoute(
    onBack: () -> Unit,
    onOpenHost: (String) -> Unit,
    onOpenFindings: () -> Unit,
    onOpenHistory: (String) -> Unit,
    viewModel: ScanViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val assessment by viewModel.assessment.collectAsStateWithLifecycle()
    RequestNotificationPermissionOnce()
    ScanScreen(state, onBack, onOpenHost, viewModel::cancel, viewModel::restart, assessment, onOpenFindings) {
        state.request?.let { onOpenHistory(networkKeyOf(it)) }
    }
}

/** Android 13+: la notificación de progreso del escaneo necesita permiso; se pide una vez, sin insistir. */
@Composable
private fun RequestNotificationPermissionOnce() {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
    val context = LocalContext.current
    var asked by rememberSaveable { mutableStateOf(false) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    LaunchedEffect(Unit) {
        val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        if (!granted && !asked) {
            asked = true
            launcher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ScanScreen(
    state: ScanState,
    onBack: () -> Unit,
    onOpenHost: (String) -> Unit,
    onCancel: () -> Unit,
    onRestart: () -> Unit,
    assessment: Assessment? = null,
    onOpenFindings: () -> Unit = {},
    onOpenHistory: () -> Unit = {},
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.scan_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.scan_back))
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (assessment != null && state.status == ScanStatus.COMPLETED) {
                item { AssessmentCard(assessment, onOpenFindings) }
                item {
                    OutlinedButton(onClick = onOpenHistory, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.history_open)) }
                }
            }
            item { StatusCard(state, onCancel, onRestart) }
            val request = state.request
            if (request != null && request.isLimited) {
                item {
                    Notice(
                        NoticeKind.WARNING,
                        Icons.Outlined.WarningAmber,
                        stringResource(R.string.scan_limited_title),
                        stringResource(R.string.scan_limited_body, request.subnet.toString(), request.scopeLabel),
                    )
                }
            }
            item {
                Text(
                    pluralStringResource(R.plurals.scan_devices_found, state.hosts.size, state.hosts.size),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
            items(state.hosts, key = { it.ip.bits }) { host ->
                HostRow(host, onClick = { onOpenHost(host.ip.toString()) })
            }
        }
    }
}

@Composable
private fun StatusCard(state: ScanState, onCancel: () -> Unit, onRestart: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            val statusText = when (state.status) {
                ScanStatus.IDLE -> stringResource(R.string.scan_status_idle)
                ScanStatus.RUNNING -> stringResource(R.string.scan_status_running, state.request?.scopeLabel.orEmpty())
                ScanStatus.COMPLETED -> stringResource(R.string.scan_status_completed, ((state.durationMillis ?: 0) / 1000).toInt())
                ScanStatus.CANCELLED -> stringResource(R.string.scan_status_cancelled)
                ScanStatus.FAILED -> stringResource(R.string.scan_status_failed, state.error.orEmpty())
            }
            Text(statusText, style = MaterialTheme.typography.titleMedium)
            if (state.isRunning) {
                LinearProgressIndicator(progress = { state.progress }, modifier = Modifier.fillMaxWidth())
            }
            PhaseList(state)
            VulnerabilitySummary(state)
            state.icmpMethod?.let {
                Text(
                    stringResource(R.string.scan_icmp_method, it),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (state.isRunning) {
                OutlinedButton(onClick = onCancel, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Outlined.Stop, contentDescription = null)
                    Text(stringResource(R.string.scan_cancel), modifier = Modifier.padding(start = 8.dp))
                }
            } else if (state.request != null) {
                Button(onClick = onRestart, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Outlined.Refresh, contentDescription = null)
                    Text(stringResource(R.string.scan_restart), modifier = Modifier.padding(start = 8.dp))
                }
            }
        }
    }
}

@Composable
private fun PhaseList(state: ScanState) {
    val phases = listOf(
        DiscoveryPhase.ICMP to R.string.phase_icmp,
        DiscoveryPhase.TCP_PING to R.string.phase_tcp,
        DiscoveryPhase.NAMES to R.string.phase_names,
        DiscoveryPhase.PORTS_TCP to R.string.phase_ports_tcp,
        DiscoveryPhase.PORTS_UDP to R.string.phase_ports_udp,
        DiscoveryPhase.SERVICES to R.string.phase_services,
        DiscoveryPhase.CHECKS to R.string.phase_checks,
        DiscoveryPhase.VULNERABILITIES to R.string.phase_vulnerabilities,
    )
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        for ((phase, label) in phases) {
            val current = state.phase
            val done = state.status == ScanStatus.COMPLETED || (current != null && current.ordinal > phase.ordinal)
            val active = state.isRunning && current == phase
            val summary = state.phaseSummaries[phase]
            val stateLabel = when {
                done && summary != null -> pluralStringResource(phaseSummaryText(phase), summary, summary)
                done -> stringResource(R.string.phase_skipped)
                active -> stringResource(R.string.phase_active)
                else -> stringResource(R.string.phase_pending)
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                // TalkBack lee la fase y su estado como un solo elemento.
                modifier = Modifier.semantics(mergeDescendants = true) {},
            ) {
                when {
                    active -> CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    done -> Icon(Icons.Outlined.CheckCircle, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                    else -> Icon(Icons.Outlined.RadioButtonUnchecked, contentDescription = null, modifier = Modifier.size(18.dp))
                }
                Spacer(Modifier.width(10.dp))
                Text(stringResource(label), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                Text(stateLabel, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/** Texto de la cifra de cada fase terminada (FR-PORT-07). */
private fun phaseSummaryText(phase: DiscoveryPhase): Int = when (phase) {
    DiscoveryPhase.ICMP, DiscoveryPhase.CHECKS -> R.plurals.phase_sum_devices
    DiscoveryPhase.TCP_PING -> R.plurals.phase_sum_new_devices
    DiscoveryPhase.NAMES -> R.plurals.phase_sum_named
    DiscoveryPhase.PORTS_TCP -> R.plurals.phase_sum_ports
    DiscoveryPhase.PORTS_UDP -> R.plurals.phase_sum_udp
    DiscoveryPhase.SERVICES -> R.plurals.phase_sum_identified
    DiscoveryPhase.VULNERABILITIES -> R.plurals.phase_sum_vulns
}

@Composable
private fun HostRow(host: Host, onClick: () -> Unit) {
    val title = host.displayName ?: host.ip.toString()
    Card(Modifier.fillMaxWidth().clickable(onClick = onClick)) {
        ListItem(
            leadingContent = { Icon(host.deviceType.icon(), contentDescription = host.deviceType.label()) },
            headlineContent = { Text(title) },
            supportingContent = {
                Column {
                    Text(
                        listOfNotNull(host.ip.toString().takeIf { it != title }, host.vendorModel).joinToString(" · ").ifEmpty { host.deviceType.label() },
                    )
                    val open = host.openPorts
                    if (open.isNotEmpty()) {
                        Text(
                            pluralStringResource(R.plurals.host_open_ports, open.size, open.size) + ": " +
                                open.take(MAX_PORTS_IN_ROW).joinToString(", ") { it.label } +
                                if (open.size > MAX_PORTS_IN_ROW) "…" else "",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    HostVulnerabilityLine(host)
                    val methods = host.methods.visible()
                    if (methods.isNotEmpty()) {
                        Text(
                            methods.joinToString(" · ") { it.shortLabel() },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            },
            trailingContent = {
                when {
                    host.isSelf -> AssistChip(onClick = onClick, label = { Text(stringResource(R.string.host_self)) })
                    host.isGateway -> AssistChip(onClick = onClick, label = { Text(stringResource(R.string.host_gateway)) })
                }
            },
        )
    }
}

private const val MAX_PORTS_IN_ROW = 4

internal fun networkKeyOf(request: com.wgnetaudit.scan.engine.ScanRequest): String =
    com.wgnetaudit.core.model.history.NetworkKeys.of(request.wifi?.connected, request.target.toString(), request.gateway)

/** Resumen del escaneo: cuántas vulnerabilidades conocidas y cuántas explotadas activamente. */
@Composable
private fun VulnerabilitySummary(state: ScanState) {
    val reports = state.hosts.flatMap { h -> h.ports.mapNotNull { it.vulnerabilities } }
    if (reports.isEmpty()) return
    val affecting = reports.flatMap { it.affecting }.distinctBy { it.cve.id }
    val kev = affecting.count { it.cve.kev != null }
    Text(
        if (affecting.isEmpty()) {
            stringResource(R.string.vuln_summary_none)
        } else {
            pluralStringResource(R.plurals.vuln_summary, affecting.size, affecting.size) +
                if (kev > 0) " · " + pluralStringResource(R.plurals.vuln_summary_kev, kev, kev) else ""
        },
        style = MaterialTheme.typography.bodyMedium,
        color = if (kev > 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
    )
    reports.firstNotNullOfOrNull { it.error }?.let {
        Text(stringResource(R.string.vuln_source_error, it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun HostVulnerabilityLine(host: Host) {
    val affecting = host.ports.mapNotNull { it.vulnerabilities }.flatMap { it.affecting }.distinctBy { it.cve.id }
    if (affecting.isEmpty()) return
    val worst = affecting.minOf { it.cve.severity.ordinal }.let { com.wgnetaudit.core.model.vuln.CvssSeverity.entries[it] }
    val kev = affecting.count { it.cve.kev != null }
    Text(
        "⚠ " + pluralStringResource(R.plurals.host_cves, affecting.size, affecting.size) + " · " + severityLabel(worst) +
            if (kev > 0) " · " + stringResource(R.string.vuln_kev_short) else "",
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.error,
    )
}

@Preview(showBackground = true)
@Composable
private fun ScanScreenPreview() {
    val subnet = Ipv4Cidr.parse("192.168.1.0/24")
    val hosts = listOf(
        Host(Ipv4Address.parse("192.168.1.1"), methods = setOf(DiscoveryMethod.GATEWAY, DiscoveryMethod.ICMP), isGateway = true),
        Host(Ipv4Address.parse("192.168.1.20"), methods = setOf(DiscoveryMethod.ICMP, DiscoveryMethod.MDNS), names = listOf(HostName("impresora.local", NameSource.MDNS))),
        Host(Ipv4Address.parse("192.168.1.34"), methods = setOf(DiscoveryMethod.SELF), isSelf = true),
    )
    WgTheme(dynamicColor = false) {
        ScanScreen(
            state = ScanState(
                status = ScanStatus.RUNNING,
                request = ScanRequest(subnet, Ipv4Address.parse("192.168.1.34"), Ipv4Address.parse("192.168.1.1"), emptyList()),
                phase = DiscoveryPhase.TCP_PING,
                progress = 0.45f,
                hosts = hosts,
                icmpMethod = "ping-socket",
            ),
            onBack = {},
            onOpenHost = {},
            onCancel = {},
            onRestart = {},
        )
    }
}
