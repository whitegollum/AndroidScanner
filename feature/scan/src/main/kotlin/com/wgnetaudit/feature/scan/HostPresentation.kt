// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.DeviceHub
import androidx.compose.material.icons.outlined.DevicesOther
import androidx.compose.material.icons.outlined.Print
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.Speaker
import androidx.compose.material.icons.outlined.SportsEsports
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.Tv
import androidx.compose.material.icons.outlined.Videocam
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.core.model.vuln.CvssSeverity

internal fun DeviceType.icon(): ImageVector = when (this) {
    DeviceType.ROUTER -> Icons.Outlined.Router
    DeviceType.PHONE -> Icons.Outlined.Smartphone
    DeviceType.COMPUTER -> Icons.Outlined.Computer
    DeviceType.PRINTER -> Icons.Outlined.Print
    DeviceType.TV -> Icons.Outlined.Tv
    DeviceType.SPEAKER -> Icons.Outlined.Speaker
    DeviceType.CAMERA -> Icons.Outlined.Videocam
    DeviceType.NAS -> Icons.Outlined.Storage
    DeviceType.IOT -> Icons.Outlined.DeviceHub
    DeviceType.GAME_CONSOLE -> Icons.Outlined.SportsEsports
    DeviceType.UNKNOWN -> Icons.Outlined.DevicesOther
}

@Composable
internal fun DeviceType.label(): String = stringResource(
    when (this) {
        DeviceType.ROUTER -> R.string.type_router
        DeviceType.PHONE -> R.string.type_phone
        DeviceType.COMPUTER -> R.string.type_computer
        DeviceType.PRINTER -> R.string.type_printer
        DeviceType.TV -> R.string.type_tv
        DeviceType.SPEAKER -> R.string.type_speaker
        DeviceType.CAMERA -> R.string.type_camera
        DeviceType.NAS -> R.string.type_nas
        DeviceType.IOT -> R.string.type_iot
        DeviceType.GAME_CONSOLE -> R.string.type_console
        DeviceType.UNKNOWN -> R.string.type_unknown
    },
)

/** Etiqueta corta del método de detección (siglas técnicas, iguales en todos los idiomas). */
internal fun DiscoveryMethod.shortLabel(): String = when (this) {
    DiscoveryMethod.ICMP -> "ICMP"
    DiscoveryMethod.TCP_PING -> "TCP"
    DiscoveryMethod.MDNS -> "mDNS"
    DiscoveryMethod.SSDP -> "UPnP"
    DiscoveryMethod.NETBIOS -> "NetBIOS"
    DiscoveryMethod.DNS_PTR -> "DNS"
    DiscoveryMethod.ARP_OPPORTUNISTIC -> "ARP"
    DiscoveryMethod.SELF -> "—"
    DiscoveryMethod.GATEWAY -> "GW"
}

internal fun NameSource.shortLabel(): String = when (this) {
    NameSource.MDNS -> "mDNS"
    NameSource.NETBIOS -> "NetBIOS"
    NameSource.DNS_PTR -> "DNS"
    NameSource.SSDP -> "UPnP"
}

@Composable
internal fun severityLabel(severity: CvssSeverity): String = stringResource(
    when (severity) {
        CvssSeverity.CRITICAL -> R.string.sev_critical
        CvssSeverity.HIGH -> R.string.sev_high
        CvssSeverity.MEDIUM -> R.string.sev_medium
        CvssSeverity.LOW -> R.string.sev_low
        CvssSeverity.NONE, CvssSeverity.UNKNOWN -> R.string.sev_unknown
    },
)

/** Métodos que aportan información (se ocultan los marcadores internos SELF/GATEWAY). */
internal fun Set<DiscoveryMethod>.visible(): List<DiscoveryMethod> =
    filter { it != DiscoveryMethod.SELF && it != DiscoveryMethod.GATEWAY }.sortedBy { it.ordinal }
