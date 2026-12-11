// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan

import androidx.compose.material.icons.outlined.FolderShared
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.runtime.setValue
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Badge
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.SettingsEthernet
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material.icons.outlined.Sensors
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.FactCheck
import androidx.compose.ui.text.font.FontFamily
import com.wgnetaudit.core.model.discovery.DeviceChecks
import androidx.compose.material.icons.outlined.Cast
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.ToggleOn
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.ManageSearch
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material.icons.outlined.Videocam
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import com.wgnetaudit.interact.Interaction
import com.wgnetaudit.interact.InteractionKind
import com.wgnetaudit.interact.InteractiveServices
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.feature.scan.findings.FindingRow
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortSummary
import com.wgnetaudit.core.model.discovery.TlsInfo
import com.wgnetaudit.core.model.vuln.CvssSeverity
import com.wgnetaudit.core.model.vuln.MatchConfidence
import com.wgnetaudit.core.model.vuln.VulnerabilityMatch
import com.wgnetaudit.core.model.vuln.VulnerabilityReport
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.LocalConfiguration
import java.text.DateFormat
import java.util.Date
import com.wgnetaudit.core.ui.component.InfoRow
import com.wgnetaudit.core.ui.component.SectionCard

@Composable
internal fun HostDetailScreenRoute(
    onBack: () -> Unit,
    onOpenFinding: (String) -> Unit,
    onInteract: (Interaction) -> Unit,
    viewModel: HostDetailViewModel = hiltViewModel(),
) {
    val host by viewModel.host.collectAsStateWithLifecycle()
    val findings by viewModel.findings.collectAsStateWithLifecycle()
    val context = androidx.compose.ui.platform.LocalContext.current
    val messages = WakeResult.entries.associateWith { wakeResultText(it) }
    HostDetailScreen(host, onBack, findings, onOpenFinding, onInteract) { mac ->
        viewModel.wake(mac) { android.widget.Toast.makeText(context, messages.getValue(it), android.widget.Toast.LENGTH_LONG).show() }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun HostDetailScreen(
    host: Host?,
    onBack: () -> Unit,
    findings: List<Finding> = emptyList(),
    onOpenFinding: (String) -> Unit = {},
    onInteract: (Interaction) -> Unit = {},
    onWake: (String) -> Unit = {},
) {
    var wakeDialog by androidx.compose.runtime.saveable.rememberSaveable { androidx.compose.runtime.mutableStateOf(false) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(host?.displayName ?: host?.ip?.toString() ?: stringResource(R.string.host_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.scan_back))
                    }
                },
            )
        },
    ) { padding ->
        if (host == null) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                Text(stringResource(R.string.host_not_found))
            }
            return@Scaffold
        }
        val unknown = stringResource(R.string.value_unknown)
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                SectionCard(stringResource(R.string.host_section_identity), icon = host.deviceType.icon()) {
                    InfoRow(stringResource(R.string.host_ip), host.ip.toString(), monospace = true)
                    InfoRow(stringResource(R.string.host_type), host.deviceType.label())
                    InfoRow(stringResource(R.string.host_vendor_model), host.vendorModel ?: unknown)
                    InfoRow(stringResource(R.string.host_os), host.os ?: unknown)
                    InfoRow(stringResource(R.string.host_mac), host.mac ?: stringResource(R.string.host_mac_unavailable), monospace = host.mac != null)
                    InfoRow(stringResource(R.string.host_rtt), host.rttMs?.let { stringResource(R.string.host_rtt_value, it) } ?: unknown)
                    if (host.isSelf) InfoRow(stringResource(R.string.host_role), stringResource(R.string.host_self))
                    if (host.isGateway) InfoRow(stringResource(R.string.host_role), stringResource(R.string.host_gateway))
                    val deviceActions = InteractiveServices.forDevice(host)
                    val canWake = host.mac != null && !host.isSelf && !host.isGateway
                    if (deviceActions.isNotEmpty() || canWake) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            deviceActions.forEach { InteractionChip(it, onInteract) }
                            if (canWake) {
                                AssistChip(
                                    onClick = { wakeDialog = true },
                                    label = { Text(stringResource(R.string.wol_action)) },
                                    leadingIcon = { Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(AssistChipDefaults.IconSize)) },
                                )
                            }
                        }
                    }
                }
            }
            if (findings.isNotEmpty()) {
                item {
                    Text(stringResource(R.string.host_section_findings), style = MaterialTheme.typography.titleMedium)
                }
                items(findings.size) { i -> FindingRow(findings[i], listOf(host), onOpenFinding) }
            }
            item {
                SectionCard(stringResource(R.string.host_section_detection), icon = Icons.Outlined.Radar) {
                    val methods = host.methods.visible()
                    Text(
                        if (methods.isEmpty()) stringResource(R.string.host_detected_self) else methods.joinToString(" · ") { it.shortLabel() },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
            host.portSummary?.let { summary ->
                item { PortsSection(host, summary, onInteract) }
            }
            host.checks?.takeIf { !it.isEmpty }?.let { checks ->
                item { ChecksSection(checks) }
            }
            if (host.names.isNotEmpty() || host.netbiosGroup != null) {
                item {
                    SectionCard(stringResource(R.string.host_section_names), icon = Icons.Outlined.Badge) {
                        host.names.forEach { InfoRow(it.source.shortLabel(), it.name, monospace = true) }
                        host.netbiosGroup?.let { InfoRow(stringResource(R.string.host_workgroup), it) }
                    }
                }
            }
            if (host.services.isNotEmpty()) {
                item {
                    SectionCard(stringResource(R.string.host_section_services), icon = Icons.Outlined.Hub) {
                        host.services.forEach { service ->
                            InfoRow(
                                service.type + (service.port?.let { ":$it" } ?: ""),
                                service.instance ?: "—",
                                monospace = false,
                            )
                        }
                    }
                }
            }
            host.upnp?.let { upnp ->
                item {
                    SectionCard(stringResource(R.string.host_section_upnp), icon = Icons.Outlined.Info) {
                        upnp.friendlyName?.let { InfoRow(stringResource(R.string.upnp_name), it) }
                        upnp.manufacturer?.let { InfoRow(stringResource(R.string.upnp_manufacturer), it) }
                        upnp.modelName?.let { InfoRow(stringResource(R.string.upnp_model), listOfNotNull(it, upnp.modelNumber).joinToString(" ")) }
                        upnp.deviceType?.let { InfoRow(stringResource(R.string.upnp_device_type), it.substringAfter(":device:", it), monospace = true) }
                        upnp.server?.let { InfoRow(stringResource(R.string.upnp_server), it, monospace = true) }
                    }
                }
            }
        }
    }
    val mac = host?.mac
    if (wakeDialog && mac != null) {
        WakeOnLanDialog(
            name = host.displayName ?: host.ip.toString(),
            initialMac = mac,
            onDismiss = { wakeDialog = false },
            onWake = {
                wakeDialog = false
                onWake(it)
            },
        )
    }
}

@Composable
private fun PortsSection(host: Host, summary: PortSummary, onInteract: (Interaction) -> Unit) {
    SectionCard(stringResource(R.string.host_section_ports), icon = Icons.Outlined.SettingsEthernet) {
        val open = host.openPorts
        if (open.isEmpty()) {
            Text(stringResource(R.string.ports_none_open), style = MaterialTheme.typography.bodyMedium)
        }
        open.forEach { port -> PortRow(port, InteractiveServices.forPort(host.ip, port), onInteract) }
        Text(
            stringResource(R.string.ports_summary_tcp, summary.tcpScanned, summary.tcpClosed, summary.tcpFiltered),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 8.dp),
        )
        if (summary.udpProbed > 0) {
            Text(
                stringResource(R.string.ports_summary_udp, summary.udpProbed, summary.udpNoResponse),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PortRow(port: PortObservation, interactions: List<Interaction>, onInteract: (Interaction) -> Unit) {
    val fp = port.fingerprint
    Column(Modifier.padding(vertical = 4.dp)) {
        InfoRow(
            port.label,
            fp?.productVersion ?: fp?.service ?: port.serviceHint ?: stringResource(R.string.ports_unknown_service),
            monospace = true,
        )
        val secondary = listOfNotNull(
            fp?.service?.takeIf { fp.productVersion != null },
            fp?.extraInfo,
            port.detail,
            fp?.confidence?.takeIf { it == Confidence.LOW && fp.productVersion != null }?.let { stringResource(R.string.fp_low_confidence) },
        )
        if (secondary.isNotEmpty()) {
            Text(secondary.joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        fp?.tls?.let { tls -> TlsLine(tls) }
        port.vulnerabilities?.let { VulnerabilityBlock(it) }
        if (interactions.isNotEmpty()) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                interactions.forEach { InteractionChip(it, onInteract) }
            }
        }
    }
}

/** Resultado de las comprobaciones automáticas de configuración (FR-INT-16). */
@Composable
private fun ChecksSection(c: DeviceChecks) {
    SectionCard(stringResource(R.string.checks_title), icon = Icons.Outlined.FactCheck) {
        c.upnpMappings?.let { mappings ->
            val active = mappings.filter { it.enabled }
            InfoRow(
                stringResource(R.string.checks_upnp),
                if (active.isEmpty()) stringResource(R.string.checks_upnp_none) else stringResource(R.string.checks_upnp_value, active.size, active.count { it.sensitive }),
            )
            active.forEach { m ->
                Text(
                    "${m.protocol} ${m.externalPort} → ${m.internalClient}:${m.internalPort}" + (m.description?.let { " · $it" } ?: ""),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = if (m.sensitive) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        c.shellyAuthDisabled?.let { InfoRow(stringResource(R.string.checks_shelly), stringResource(if (it) R.string.checks_no_password else R.string.checks_password)) }
        c.esphomeEncrypted?.let {
            InfoRow(
                stringResource(R.string.checks_esphome),
                stringResource(if (it) R.string.checks_encrypted else R.string.checks_plain) + (c.esphomeVersion?.let { v -> " · $v" } ?: ""),
            )
        }
        c.onvifOpenInfo?.let { InfoRow(stringResource(R.string.checks_onvif), stringResource(if (it) R.string.checks_no_password else R.string.checks_password)) }
        c.netbiosUsers?.let { users ->
            InfoRow(stringResource(R.string.checks_netbios), if (users.isEmpty()) stringResource(R.string.checks_netbios_none) else users.joinToString(", "))
        }
        c.castSsid?.let { InfoRow(stringResource(R.string.checks_cast), it) }
        if (c.ippModel != null || c.ippName != null || c.ippSecure != null) {
            val parts = listOfNotNull(
                c.ippModel ?: c.ippName,
                c.ippFirmware?.let { stringResource(R.string.checks_ipp_firmware, it) },
                c.ippSecure?.let { stringResource(if (it) R.string.checks_ipp_tls else R.string.checks_ipp_no_tls) },
            )
            InfoRow(stringResource(R.string.checks_ipp), parts.joinToString(" · "))
        }
        if (c.dnsVersion != null || c.dnsDnssecValidates != null || c.dnsRebindProtected != null) {
            InfoRow(stringResource(R.string.checks_dns), c.dnsVersion ?: stringResource(R.string.checks_dns_unknown_version))
            if (c.dnsDnssecValidates == null && c.dnsRebindProtected == null) {
                Text(stringResource(R.string.checks_dns_offline), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            c.dnsDnssecValidates?.let { InfoRow(stringResource(R.string.checks_dnssec), stringResource(if (it) R.string.checks_dnssec_yes else R.string.checks_dnssec_no)) }
            c.dnsRebindProtected?.let { InfoRow(stringResource(R.string.checks_rebind), stringResource(if (it) R.string.checks_rebind_yes else R.string.checks_rebind_no)) }
        }
        c.rpcPrograms?.takeIf { it.isNotEmpty() }?.let { programs ->
            InfoRow(stringResource(R.string.checks_rpc), programs.map { it.substringBefore(' ') }.distinct().joinToString(", "))
        }
        c.nfsExports?.let { exports ->
            InfoRow(stringResource(R.string.checks_nfs), if (exports.isEmpty()) stringResource(R.string.checks_nfs_none) else exports.size.toString())
            val everyone = stringResource(R.string.checks_nfs_everyone)
            exports.forEach { e ->
                Text(
                    "${e.path} → " + (if (e.clients.isEmpty()) everyone else e.clients.joinToString(", ")),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = if (e.world) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/** Botón para abrir el cliente del servicio (FR-INT-01). */
@Composable
private fun InteractionChip(interaction: Interaction, onInteract: (Interaction) -> Unit) {
    val (icon, label) = when (interaction.kind) {
        InteractionKind.WEB -> Icons.Outlined.OpenInBrowser to stringResource(R.string.interact_web)
        InteractionKind.FTP -> Icons.Outlined.FolderOpen to stringResource(R.string.interact_ftp)
        InteractionKind.RTSP -> Icons.Outlined.Videocam to stringResource(R.string.interact_rtsp)
        InteractionKind.SNMP -> Icons.Outlined.ManageSearch to stringResource(R.string.interact_snmp)
        InteractionKind.MQTT -> Icons.Outlined.Sensors to stringResource(R.string.interact_mqtt)
        InteractionKind.UPNP_IGD -> Icons.Outlined.SettingsEthernet to stringResource(R.string.interact_igd)
        InteractionKind.ONVIF -> Icons.Outlined.Videocam to stringResource(R.string.interact_onvif)
        InteractionKind.NETBIOS -> Icons.Outlined.Computer to stringResource(R.string.interact_netbios)
        InteractionKind.MDNS -> Icons.Outlined.Hub to stringResource(R.string.interact_mdns)
        InteractionKind.CAST -> Icons.Outlined.Cast to stringResource(R.string.interact_cast)
        InteractionKind.SHELLY -> Icons.Outlined.ToggleOn to stringResource(R.string.interact_shelly)
        InteractionKind.ESPHOME -> Icons.Outlined.Memory to stringResource(R.string.interact_esphome)
        InteractionKind.TELNET, InteractionKind.SSH -> Icons.Outlined.Terminal to stringResource(R.string.interact_terminal)
        InteractionKind.TCP -> Icons.Outlined.Terminal to stringResource(R.string.interact_tcp)
        InteractionKind.SMB -> Icons.Outlined.FolderShared to stringResource(R.string.interact_smb)
        // Solo comprobaciones automáticas (D-53): InteractiveServices.forHost no los devuelve.
        InteractionKind.IPP, InteractionKind.DNS, InteractionKind.NFS -> Icons.Outlined.FactCheck to stringResource(R.string.checks_title)
    }
    AssistChip(
        onClick = { onInteract(interaction) },
        label = { Text(label) },
        leadingIcon = { Icon(icon, contentDescription = null, modifier = Modifier.size(AssistChipDefaults.IconSize)) },
    )
}

@Composable
private fun VulnerabilityBlock(report: VulnerabilityReport) {
    val affecting = report.affecting
    val error = report.error
    val fetchedAt = report.fetchedAtMillis
    val note = when {
        error != null && report.cpe == null -> stringResource(R.string.vuln_not_checked, error)
        affecting.isEmpty() && report.productCveCount > 0 -> stringResource(R.string.vuln_none_for_version, report.productCveCount)
        affecting.isEmpty() -> stringResource(R.string.vuln_none_known)
        else -> null
    }
    Column(Modifier.padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        note?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        affecting.take(MAX_CVES_SHOWN).forEach { CveRow(it) }
        if (affecting.size > MAX_CVES_SHOWN) {
            Text(stringResource(R.string.vuln_more, affecting.size - MAX_CVES_SHOWN), style = MaterialTheme.typography.bodySmall)
        }
        if (report.fromCache && fetchedAt != null) {
            val date = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(fetchedAt))
            Text(stringResource(R.string.vuln_cached, date), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun CveRow(match: VulnerabilityMatch) {
    val cve = match.cve
    val uriHandler = LocalUriHandler.current
    val spanish = LocalConfiguration.current.locales[0].language == "es"
    val description = (if (spanish) cve.descriptionEs ?: cve.descriptionEn else cve.descriptionEn ?: cve.descriptionEs).orEmpty()
    Column(Modifier.fillMaxWidth().clickable { uriHandler.openUri(cve.nvdUrl) }.padding(vertical = 2.dp)) {
        val header = buildList {
            add(cve.id)
            cve.cvss?.let { add("CVSS ${"%.1f".format(it.baseScore)} ${severityLabel(it.severity)}") }
            if (cve.kev != null) add(stringResource(R.string.vuln_kev))
        }.joinToString(" · ")
        Text(
            header,
            style = MaterialTheme.typography.labelLarge,
            color = if (cve.kev != null || cve.severity == CvssSeverity.CRITICAL) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
        )
        Text(description.take(MAX_DESCRIPTION) + if (description.length > MAX_DESCRIPTION) "…" else "", style = MaterialTheme.typography.bodySmall)
        val meta = listOfNotNull(
            confidenceLabel(match.confidence),
            cve.epss?.let { stringResource(R.string.vuln_epss, it.score * 100) },
            cve.published?.let { stringResource(R.string.vuln_published, it) },
        ).joinToString(" · ")
        Text(meta, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun confidenceLabel(c: MatchConfidence): String = stringResource(
    when (c) {
        MatchConfidence.CONFIRMED_VERSION -> R.string.vuln_conf_confirmed
        MatchConfidence.PROBABLE -> R.string.vuln_conf_probable
        MatchConfidence.PRODUCT_ONLY -> R.string.vuln_conf_product
    },
)

private const val MAX_CVES_SHOWN = 8
private const val MAX_DESCRIPTION = 220

@Composable
private fun TlsLine(tls: TlsInfo) {
    val parts = mutableListOf<String>()
    tls.negotiatedVersion?.let { parts += it }
    if (tls.legacyVersionsAccepted.isNotEmpty()) {
        parts += stringResource(R.string.tls_legacy, tls.legacyVersionsAccepted.joinToString("/"))
    }
    tls.certificate?.let { cert ->
        parts += if (cert.selfSigned) stringResource(R.string.tls_self_signed) else stringResource(R.string.tls_issued_by, cert.issuer)
        val expiry = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(cert.notAfterMillis))
        parts += if (cert.isExpired(System.currentTimeMillis())) stringResource(R.string.tls_expired, expiry) else stringResource(R.string.tls_expires, expiry)
        cert.keyBits?.let { parts += "${cert.keyAlgorithm} $it bits" }
    }
    Text(
        "TLS: " + parts.joinToString(" · "),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}
