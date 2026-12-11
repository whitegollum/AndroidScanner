// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.common.net.AddressRanges
import com.wgnetaudit.core.common.net.AddressScope
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.audit.WifiObservation
import com.wgnetaudit.core.model.network.LinkInfo
import com.wgnetaudit.core.model.network.ScanSegments
import com.wgnetaudit.scan.discovery.TimingProfile
import com.wgnetaudit.scan.ports.PortSelection

/** Qué escanear y cómo (SPEC-001 §9.1, FR-PORT-02/04/06). Serializable para reanudar (§9.4). */
@kotlinx.serialization.Serializable
data class ScanRequest(
    val subnet: Ipv4Cidr,
    val self: Ipv4Address,
    val gateway: Ipv4Address?,
    val dnsServers: List<Ipv4Address>,
    val profile: TimingProfile = TimingProfile.NORMAL,
    /** Puertos TCP a escanear tras el descubrimiento (FR-PORT-02). */
    val ports: PortSelection = PortSelection.QUICK,
    /** Comprobación SNMP con community `public` (FR-PORT-06, activada por defecto por D-05). */
    val snmpPublic: Boolean = true,
    /** Wi-Fi al empezar (Fase 0): seguridad, WPS y redes vecinas para las reglas FR-WIFI. */
    val wifi: WifiObservation? = null,
    /** Segmentos /24 elegidos por el usuario en subredes grandes (FR-NET-02); nulo = la /24 propia. */
    val segments: ScanSegments? = null,
    /** Comprobaciones automáticas de configuración (FR-INT-16), activadas por defecto. */
    val deviceChecks: Boolean = true,
) {
    init {
        require(self in subnet) { "La IP propia $self no está en $subnet" }
        require(AddressRanges.isAuditable(subnet)) { "Solo se escanean rangos privados (ETH-01): $subnet" }
        segments?.let { require(it.last < ScanSegments.count(subnet)) { "Segmentos fuera de $subnet" } }
    }

    /** En subredes mayores que /22 se escanea por defecto solo la /24 propia (FR-NET-02). */
    val isLimited: Boolean get() = subnet.prefixLength < MAX_DEFAULT_PREFIX

    /** Rango por defecto; identifica la red en el historial aunque se elijan otros segmentos (D-48). */
    val target: Ipv4Cidr get() = if (isLimited) Ipv4Cidr.of(self, LIMITED_PREFIX) else subnet

    /** Lo que de verdad se escanea: la subred, la /24 propia o los segmentos elegidos. */
    val scope: AddressScope
        get() = when {
            !isLimited -> subnet
            segments != null -> if (segments.size == 1) ScanSegments.segment(subnet, segments.first) else segments.range(subnet)
            else -> target
        }

    /** Texto del rango escaneado para mostrarlo y guardarlo en el historial. */
    val scopeLabel: String get() = scope.toString()

    companion object {
        const val MAX_DEFAULT_PREFIX = 22
        const val LIMITED_PREFIX = 24

        /** Construye la petición desde la red actual; nulo si no tiene IPv4 o subred. */
        fun from(
            link: LinkInfo,
            profile: TimingProfile = TimingProfile.NORMAL,
            ports: PortSelection = PortSelection.QUICK,
            snmpPublic: Boolean = true,
            wifi: WifiObservation? = null,
            segments: ScanSegments? = null,
            deviceChecks: Boolean = true,
        ): ScanRequest? {
            val subnet = link.subnet ?: return null
            val self = link.ipv4 ?: return null
            if (!AddressRanges.isAuditable(subnet)) return null
            return ScanRequest(
                subnet = subnet,
                self = self,
                gateway = link.gateway?.takeIf { it in subnet },
                dnsServers = link.dnsServers.mapNotNull(Ipv4Address::parseOrNull),
                profile = profile,
                ports = ports,
                snmpPublic = snmpPublic,
                wifi = wifi,
                segments = segments?.takeIf { subnet.prefixLength < MAX_DEFAULT_PREFIX && it.last < ScanSegments.count(subnet) },
                deviceChecks = deviceChecks,
            )
        }
    }
}
