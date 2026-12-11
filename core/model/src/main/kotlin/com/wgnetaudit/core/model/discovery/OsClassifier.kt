// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.discovery

/**
 * Sistema operativo probable (SPEC-001 FR-FP-04). Sin root no hay fingerprinting de pila TCP/IP
 * (PLT-01), así que se deduce de banners, la descripción SNMP, servicios anunciados y puertos.
 */
object OsClassifier {

    fun classify(host: Host): String? {
        // 1. Lo que dicen los propios servicios identificados (el más repetido).
        host.ports.mapNotNull { it.fingerprint?.os }
            .groupingBy { it }.eachCount().maxByOrNull { it.value }?.key
            ?.let { return it }

        // 2. Descripción SNMP (sysDescr).
        host.ports.firstOrNull { it.port == SNMP_PORT && it.protocol == Protocol.UDP }?.detail?.let { fromText(it) }?.let { return it }

        // 3. Servicios y puertos característicos.
        val types = host.services.map { it.type.lowercase() }
        val tcp = host.openPorts.filter { it.protocol == Protocol.TCP }.map { it.port }.toSet()
        return when {
            62078 in tcp -> "iOS / iPadOS"
            types.any { it.startsWith("_companion-link") || it.startsWith("_apple-mobdev") } -> "Apple (iOS/macOS)"
            3389 in tcp || 135 in tcp -> "Windows"
            types.any { it.startsWith("_androidtvremote") } -> "Android TV"
            else -> null
        }
    }

    internal fun fromText(text: String): String? {
        val t = text.lowercase()
        return when {
            "routeros" in t -> "RouterOS"
            "cisco ios" in t -> "Cisco IOS"
            "windows" in t -> "Windows"
            "darwin" in t || "macos" in t -> "macOS"
            "freebsd" in t -> "FreeBSD"
            "openwrt" in t -> "OpenWrt"
            "linux" in t -> "Linux"
            else -> null
        }
    }

    private const val SNMP_PORT = 161
}
