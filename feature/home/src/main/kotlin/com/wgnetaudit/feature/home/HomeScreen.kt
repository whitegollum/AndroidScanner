// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.outlined.Gavel
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.outlined.Settings
import com.wgnetaudit.core.model.settings.ScanSettings
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import com.wgnetaudit.scan.discovery.TimingProfile
import com.wgnetaudit.scan.ports.PortSelection
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedButton
import androidx.compose.runtime.LaunchedEffect
import com.wgnetaudit.scan.engine.ScanStatus
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.LocationOff
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material.icons.outlined.Wifi
import androidx.compose.material.icons.outlined.WifiOff
import androidx.compose.material.icons.outlined.WifiFind
import androidx.compose.material.icons.outlined.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.network.LinkInfo
import com.wgnetaudit.core.model.network.NetworkState
import com.wgnetaudit.core.model.network.ScanEligibility
import com.wgnetaudit.core.model.network.ScanEligibilityPolicy
import com.wgnetaudit.core.model.network.WifiDetails
import com.wgnetaudit.core.model.network.WifiDetailsAvailability
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.model.network.WifiStandard
import com.wgnetaudit.core.ui.component.InfoRow
import com.wgnetaudit.core.model.network.ScanSegments
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.net.platform.LocationAccess

/** Acciones de la pantalla de inicio, agrupadas para no arrastrar muchos parámetros. */
internal data class HomeActions(
    val onOpenAbout: () -> Unit = {},
    val onRequestLocationPermission: () -> Unit = {},
    val onOpenLocationSettings: () -> Unit = {},
    val onAudit: () -> Unit = {},
    val onViewScan: () -> Unit = {},
    val onAuthorizationConfirmed: () -> Unit = {},
    val onAuthorizationDismissed: () -> Unit = {},
    val onOpenSettings: () -> Unit = {},
    val onHistory: () -> Unit = {},
    val onResume: () -> Unit = {},
    val onDiscardInterrupted: () -> Unit = {},
    val onChooseSegments: () -> Unit = {},
    val onWifiNetworks: () -> Unit = {},
    /** Consola serie de un dispositivo Bruce por USB (SPEC-002). */
    val onBruce: () -> Unit = {},
)

@Composable
internal fun HomeScreenRoute(
    onOpenAbout: () -> Unit,
    onOpenScan: () -> Unit,
    onOpenHistory: (String) -> Unit,
    onOpenSettings: () -> Unit,
    onOpenSegments: () -> Unit,
    onOpenWifiNetworks: () -> Unit = {},
    onOpenBruce: () -> Unit = {},
    viewModel: HomeViewModel = hiltViewModel(),
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    // Al volver de Ajustes (ubicación activada, permiso concedido) se reevalúa la red.
    LifecycleResumeEffect(Unit) {
        viewModel.refresh()
        onPauseOrDispose { }
    }
    LaunchedEffect(viewModel) {
        viewModel.navigation.collect {
            when (it) {
                HomeNavigation.OpenScan -> onOpenScan()
                is HomeNavigation.OpenHistory -> onOpenHistory(it.networkKey)
            }
        }
    }
    val context = LocalContext.current
    var needsNearby by remember { mutableStateOf(needsNearbyWifiPermission(context)) }
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        needsNearby = needsNearbyWifiPermission(context)
        viewModel.refresh()
    }

    HomeScreen(
        state = state,
        needsNearbyPermission = needsNearby,
        actions = HomeActions(
            onOpenAbout = onOpenAbout,
            onRequestLocationPermission = { permissionLauncher.launch(LocationAccess.REQUIRED_PERMISSIONS) },
            onOpenLocationSettings = { context.startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)) },
            onAudit = viewModel::onAuditClicked,
            onViewScan = viewModel::onViewScanClicked,
            onAuthorizationConfirmed = viewModel::onAuthorizationConfirmed,
            onAuthorizationDismissed = viewModel::onAuthorizationDismissed,
            onOpenSettings = onOpenSettings,
            onHistory = viewModel::onHistoryClicked,
            onResume = viewModel::onResumeClicked,
            onDiscardInterrupted = viewModel::onDiscardInterrupted,
            onChooseSegments = onOpenSegments,
            onWifiNetworks = onOpenWifiNetworks,
            onBruce = onOpenBruce,
        ),
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun HomeScreen(state: HomeUiState, actions: HomeActions, needsNearbyPermission: Boolean = false) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.home_title)) },
                actions = {
                    IconButton(onClick = actions.onWifiNetworks) {
                        Icon(Icons.Outlined.WifiFind, contentDescription = stringResource(R.string.wifi_title))
                    }
                    IconButton(onClick = actions.onBruce) {
                        Icon(Icons.Outlined.Usb, contentDescription = stringResource(R.string.home_bruce))
                    }
                    IconButton(onClick = actions.onOpenSettings) {
                        Icon(Icons.Outlined.Settings, contentDescription = stringResource(R.string.home_settings))
                    }
                    IconButton(onClick = actions.onOpenAbout) {
                        Icon(Icons.Outlined.Info, contentDescription = stringResource(R.string.home_about))
                    }
                },
            )
        },
    ) { padding ->
        when (state) {
            HomeUiState.Loading -> Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
            is HomeUiState.Ready -> {
                ReadyContent(state = state, contentPadding = padding, actions = actions, needsNearbyPermission = needsNearbyPermission)
                state.authorizationPrompt?.let { AuthorizationDialog(it, actions) }
            }
        }
    }
}

@Composable
private fun ReadyContent(state: HomeUiState.Ready, contentPadding: PaddingValues, actions: HomeActions, needsNearbyPermission: Boolean) {
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(contentPadding),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { EligibilityNotices(state.eligibility, state.segments, actions.onChooseSegments) }
        state.interrupted?.let { item { InterruptedCard(actions) } }
        item { AuditActions(state, actions) }
        if (needsNearbyPermission && state.network is NetworkState.Wifi) {
            item {
                Notice(
                    kind = NoticeKind.INFO,
                    icon = Icons.Outlined.Wifi,
                    title = stringResource(R.string.nearby_title),
                    body = stringResource(R.string.nearby_body),
                    action = { TextButton(onClick = actions.onRequestLocationPermission) { Text(stringResource(R.string.location_permission_action)) } },
                )
            }
        }
        if (state.eligibility is ScanEligibility.Allowed) item { OptionsSummary(state.settings, actions) }

        val network = state.network
        if (network is NetworkState.Wifi) {
            item {
                WifiSection(
                    wifi = network.wifi,
                    availability = network.wifiDetailsAvailability,
                    onRequestLocationPermission = actions.onRequestLocationPermission,
                    onOpenLocationSettings = actions.onOpenLocationSettings,
                    onWifiNetworks = actions.onWifiNetworks,
                )
            }
            item { LinkSection(network.link) }
        }
    }
}

/** Android 13+: sin "dispositivos Wi-Fi cercanos" no hay resultados de escaneo (WPS, redes gemelas). */
private fun needsNearbyWifiPermission(context: android.content.Context): Boolean =
    android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU &&
        androidx.core.content.ContextCompat.checkSelfPermission(context, android.Manifest.permission.NEARBY_WIFI_DEVICES) !=
        android.content.pm.PackageManager.PERMISSION_GRANTED

@Composable
private fun AuditActions(state: HomeUiState.Ready, actions: HomeActions) {
    val canScan = state.eligibility is ScanEligibility.Allowed
    val running = state.scanStatus == ScanStatus.RUNNING
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = actions.onAudit, enabled = canScan && !running, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Outlined.Radar, contentDescription = null)
            Text(stringResource(R.string.home_audit_button), modifier = Modifier.padding(start = 8.dp))
        }
        if (state.hasHistory) {
            OutlinedButton(onClick = actions.onHistory, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.home_history))
            }
        }
        if (state.scanStatus != ScanStatus.IDLE) {
            OutlinedButton(onClick = actions.onViewScan, modifier = Modifier.fillMaxWidth()) {
                Text(
                    if (running) {
                        stringResource(R.string.home_view_running_scan)
                    } else {
                        pluralStringResource(R.plurals.home_view_last_scan, state.lastScanHostCount, state.lastScanHostCount)
                    },
                )
            }
        }
    }
}

/** Resumen de las opciones de escaneo; se cambian en Ajustes (FR-UX-01). */
@Composable
private fun OptionsSummary(settings: ScanSettings, actions: HomeActions) {
    val ports = stringResource(if (settings.ports == "STANDARD") R.string.options_ports_standard else R.string.options_ports_quick)
    val speed = stringResource(
        when (settings.profile) {
            "STEALTH" -> R.string.options_speed_stealth
            "AGGRESSIVE" -> R.string.options_speed_fast
            else -> R.string.options_speed_normal
        },
    )
    val snmp = stringResource(if (settings.snmpPublic) R.string.options_snmp_on else R.string.options_snmp_off)
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Outlined.Tune, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            listOf(ports, speed, snmp).joinToString(" · "),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f).padding(start = 8.dp),
        )
        TextButton(onClick = actions.onOpenSettings) { Text(stringResource(R.string.options_change)) }
    }
}

@Composable
private fun InterruptedCard(actions: HomeActions) {
    Notice(
        kind = NoticeKind.WARNING,
        icon = Icons.Outlined.WarningAmber,
        title = stringResource(R.string.resume_title),
        body = stringResource(R.string.resume_body),
        action = {
            Row {
                TextButton(onClick = actions.onResume) { Text(stringResource(R.string.resume_action)) }
                TextButton(onClick = actions.onDiscardInterrupted) { Text(stringResource(R.string.resume_discard)) }
            }
        },
    )
}

@Composable
private fun AuthorizationDialog(prompt: AuthorizationPrompt, actions: HomeActions) {
    AlertDialog(
        onDismissRequest = actions.onAuthorizationDismissed,
        icon = { Icon(Icons.Outlined.Gavel, contentDescription = null) },
        title = { Text(stringResource(R.string.auth_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    prompt.networkName?.let { stringResource(R.string.auth_body_named, it) }
                        ?: stringResource(R.string.auth_body_unnamed),
                )
                if (!prompt.canRemember) {
                    Text(
                        stringResource(R.string.auth_cannot_remember),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = actions.onAuthorizationConfirmed) { Text(stringResource(R.string.auth_confirm)) }
        },
        dismissButton = {
            TextButton(onClick = actions.onAuthorizationDismissed) { Text(stringResource(R.string.auth_cancel)) }
        },
    )
}

@Composable
private fun EligibilityNotices(eligibility: ScanEligibility, segments: ScanSegments?, onChooseSegments: () -> Unit) {
    when (eligibility) {
        is ScanEligibility.Blocked -> {
            val (title, body) = when (eligibility.reason) {
                ScanEligibility.BlockReason.NO_CONNECTION -> R.string.block_no_connection_title to R.string.block_no_connection_body
                ScanEligibility.BlockReason.NOT_WIFI -> R.string.block_not_wifi_title to R.string.block_not_wifi_body
                ScanEligibility.BlockReason.VPN_ACTIVE -> R.string.block_vpn_title to R.string.block_vpn_body
                ScanEligibility.BlockReason.NO_IPV4 -> R.string.block_no_ipv4_title to R.string.block_no_ipv4_body
                ScanEligibility.BlockReason.NOT_PRIVATE_RANGE -> R.string.block_public_title to R.string.block_public_body
            }
            Notice(NoticeKind.BLOCKING, Icons.Outlined.WifiOff, stringResource(title), stringResource(body))
        }
        is ScanEligibility.Allowed -> eligibility.warnings.forEach { warning ->
            if (warning == ScanEligibility.Warning.SUBNET_TOO_LARGE) {
                LargeSubnetNotice(eligibility, segments, onChooseSegments)
                return@forEach
            }
            val (title, body) = when (warning) {
                ScanEligibility.Warning.SUBNET_TOO_LARGE ->
                    stringResource(R.string.warn_large_subnet_title) to
                        pluralStringResource(
                            R.plurals.warn_large_subnet_body,
                            eligibility.target.hostCount.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                            eligibility.target.toString(),
                            eligibility.target.hostCount,
                        )
                ScanEligibility.Warning.METERED ->
                    stringResource(R.string.warn_metered_title) to stringResource(R.string.warn_metered_body)
            }
            Notice(NoticeKind.WARNING, Icons.Outlined.WarningAmber, title, body, Modifier.padding(bottom = 8.dp))
        }
    }
}

/** Aviso de red grande con el rango que se escaneará y el acceso al selector de segmentos (FR-NET-02). */
@Composable
private fun LargeSubnetNotice(eligibility: ScanEligibility.Allowed, segments: ScanSegments?, onChooseSegments: () -> Unit) {
    val subnet = eligibility.target
    val body = pluralStringResource(
        R.plurals.warn_large_subnet_body,
        subnet.hostCount.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
        subnet.toString(),
        subnet.hostCount,
    )
    val selected = segments?.let { stringResource(R.string.segments_selected, it.range(subnet).toString(), it.size) }
        ?: stringResource(R.string.segments_default)
    Notice(
        NoticeKind.WARNING,
        Icons.Outlined.WarningAmber,
        stringResource(R.string.warn_large_subnet_title),
        body + "\n\n" + selected,
        Modifier.padding(bottom = 8.dp),
        action = { TextButton(onClick = onChooseSegments) { Text(stringResource(R.string.segments_choose)) } },
    )
}

@Composable
private fun WifiSection(
    wifi: WifiDetails?,
    availability: WifiDetailsAvailability,
    onRequestLocationPermission: () -> Unit,
    onOpenLocationSettings: () -> Unit,
    onWifiNetworks: () -> Unit = {},
) {
    SectionCard(title = stringResource(R.string.section_wifi), icon = Icons.Outlined.Wifi) {
        when (availability) {
            WifiDetailsAvailability.MISSING_LOCATION_PERMISSION -> Notice(
                kind = NoticeKind.INFO,
                icon = Icons.Outlined.LocationOff,
                title = stringResource(R.string.location_permission_title),
                body = stringResource(R.string.location_permission_body),
                action = {
                    TextButton(onClick = onRequestLocationPermission) {
                        Text(stringResource(R.string.location_permission_action))
                    }
                },
            )
            WifiDetailsAvailability.LOCATION_DISABLED -> Notice(
                kind = NoticeKind.INFO,
                icon = Icons.Outlined.LocationOff,
                title = stringResource(R.string.location_disabled_title),
                body = stringResource(R.string.location_disabled_body),
                action = {
                    TextButton(onClick = onOpenLocationSettings) {
                        Text(stringResource(R.string.location_disabled_action))
                    }
                },
            )
            WifiDetailsAvailability.AVAILABLE, WifiDetailsAvailability.UNAVAILABLE -> Unit
        }
        val unknown = stringResource(R.string.value_unknown)
        InfoRow(stringResource(R.string.label_ssid), wifi?.ssid ?: unknown)
        InfoRow(stringResource(R.string.label_bssid), wifi?.bssid ?: unknown, monospace = true)
        InfoRow(stringResource(R.string.label_security), securityLabel(wifi?.security))
        InfoRow(
            stringResource(R.string.label_band),
            wifi?.frequencyMhz?.let { stringResource(R.string.value_frequency, bandLabel(wifi), it) } ?: unknown,
        )
        InfoRow(stringResource(R.string.label_standard), standardLabel(wifi?.standard))
        InfoRow(
            stringResource(R.string.label_signal),
            wifi?.rssiDbm?.let { stringResource(R.string.value_dbm, it) } ?: unknown,
        )
        InfoRow(
            stringResource(R.string.label_link_speed),
            wifi?.linkSpeedMbps?.let { stringResource(R.string.value_mbps, it) } ?: unknown,
        )
        OutlinedButton(onClick = onWifiNetworks, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
            Icon(Icons.Outlined.WifiFind, contentDescription = null)
            Text(stringResource(R.string.wifi_scan_button), modifier = Modifier.padding(start = 8.dp))
        }
    }
}

@Composable
private fun LinkSection(link: LinkInfo) {
    val unknown = stringResource(R.string.value_unknown)
    SectionCard(title = stringResource(R.string.section_lan), icon = Icons.Outlined.Lan) {
        InfoRow(stringResource(R.string.label_interface), link.interfaceName ?: unknown, monospace = true)
        InfoRow(
            stringResource(R.string.label_ip),
            link.ipv4?.let { ip -> link.subnet?.let { "$ip/${it.prefixLength}" } ?: ip.toString() } ?: unknown,
            monospace = true,
        )
        InfoRow(stringResource(R.string.label_subnet), link.subnet?.toString() ?: unknown, monospace = true)
        InfoRow(
            stringResource(R.string.label_hosts),
            link.subnet?.hostCount?.toString() ?: unknown,
        )
        InfoRow(stringResource(R.string.label_gateway), link.gateway?.toString() ?: unknown, monospace = true)
        InfoRow(
            stringResource(R.string.label_dns),
            link.dnsServers.joinToString("\n").ifEmpty { unknown },
            monospace = true,
        )
        if (link.ipv6Addresses.isNotEmpty()) {
            InfoRow(stringResource(R.string.label_ipv6), link.ipv6Addresses.joinToString("\n"), monospace = true)
        }
    }
}

@Composable
private fun bandLabel(wifi: WifiDetails): String = stringResource(
    when (wifi.band) {
        com.wgnetaudit.core.model.network.WifiBand.GHZ_2_4 -> R.string.band_2_4
        com.wgnetaudit.core.model.network.WifiBand.GHZ_5 -> R.string.band_5
        com.wgnetaudit.core.model.network.WifiBand.GHZ_6 -> R.string.band_6
        com.wgnetaudit.core.model.network.WifiBand.GHZ_60 -> R.string.band_60
        com.wgnetaudit.core.model.network.WifiBand.UNKNOWN -> R.string.value_unknown
    },
)

@Composable
private fun standardLabel(standard: WifiStandard?): String = when (standard) {
    WifiStandard.LEGACY -> "802.11a/b/g"
    WifiStandard.WIFI_4 -> "Wi-Fi 4 (802.11n)"
    WifiStandard.WIFI_5 -> "Wi-Fi 5 (802.11ac)"
    WifiStandard.WIFI_6 -> "Wi-Fi 6 (802.11ax)"
    WifiStandard.WIFI_7 -> "Wi-Fi 7 (802.11be)"
    WifiStandard.WIGIG -> "WiGig (802.11ad)"
    WifiStandard.UNKNOWN, null -> stringResource(R.string.value_unknown)
}

@Composable
private fun securityLabel(security: WifiSecurity?): String = when (security) {
    WifiSecurity.OPEN -> stringResource(R.string.security_open)
    WifiSecurity.OWE -> "OWE (Enhanced Open)"
    WifiSecurity.WEP -> "WEP"
    WifiSecurity.WPA_PSK -> "WPA"
    WifiSecurity.WPA2_PSK -> "WPA2-Personal"
    WifiSecurity.WPA3_SAE -> "WPA3-Personal"
    WifiSecurity.WPA2_WPA3_TRANSITION -> "WPA2/WPA3"
    WifiSecurity.ENTERPRISE -> "WPA2-Enterprise"
    WifiSecurity.WPA3_ENTERPRISE -> "WPA3-Enterprise"
    WifiSecurity.OTHER -> stringResource(R.string.security_other)
    WifiSecurity.UNKNOWN, null -> stringResource(R.string.value_unknown)
}

@Preview(showBackground = true)
@Composable
private fun HomeScreenPreview() {
    val ip = Ipv4Address.parse("192.168.1.34")
    val network = NetworkState.Wifi(
        link = LinkInfo(
            interfaceName = "wlan0",
            ipv4 = ip,
            subnet = Ipv4Cidr.of(ip, 24),
            gateway = Ipv4Address.parse("192.168.1.1"),
            dnsServers = listOf("192.168.1.1"),
            ipv6Addresses = emptyList(),
            metered = false,
        ),
        wifi = WifiDetails("MiCasa", "a4:2b:b0:11:22:33", 5180, -52, 866, WifiStandard.WIFI_6, WifiSecurity.WPA2_PSK),
        wifiDetailsAvailability = WifiDetailsAvailability.AVAILABLE,
    )
    WgTheme(dynamicColor = false) {
        HomeScreen(state = HomeUiState.Ready(network, ScanEligibilityPolicy.evaluate(network)), actions = HomeActions())
    }
}
