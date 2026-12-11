// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.discovery

import kotlinx.serialization.Serializable

import com.wgnetaudit.core.common.net.Ipv4Address

/** Cómo se detectó un host (SPEC-001 §7.2). */
enum class DiscoveryMethod { ICMP, TCP_PING, MDNS, SSDP, NETBIOS, DNS_PTR, ARP_OPPORTUNISTIC, SELF, GATEWAY }

/** De dónde viene un nombre de host; se muestra siempre con su fuente (FR-DISC-04). */
enum class NameSource { MDNS, NETBIOS, DNS_PTR, SSDP }

@Serializable
data class HostName(val name: String, val source: NameSource)

enum class DeviceType { ROUTER, PHONE, COMPUTER, PRINTER, TV, SPEAKER, CAMERA, NAS, IOT, GAME_CONSOLE, UNKNOWN }

/** Un servicio anunciado por mDNS/DNS-SD, p. ej. `_ipp._tcp` con instancia "Impresora salón". */
@Serializable
data class AnnouncedService(val type: String, val instance: String?, val port: Int?)

/** Datos de un dispositivo UPnP sacados de su XML de descripción. */
@Serializable
data class UpnpInfo(
    val friendlyName: String?,
    val manufacturer: String?,
    val modelName: String?,
    val modelNumber: String?,
    val deviceType: String?,
    val udn: String?,
    val server: String?,
)

/**
 * Host vivo descubierto en la red, con todo lo que se sabe de él (FR-DISC-04).
 * Inmutable: cada nueva pista produce una copia actualizada.
 */
@Serializable
data class Host(
    val ip: Ipv4Address,
    val methods: Set<DiscoveryMethod> = emptySet(),
    val rttMs: Double? = null,
    val names: List<HostName> = emptyList(),
    val mac: String? = null,
    val services: List<AnnouncedService> = emptyList(),
    val txt: Map<String, String> = emptyMap(),
    val upnp: UpnpInfo? = null,
    val netbiosGroup: String? = null,
    val deviceType: DeviceType = DeviceType.UNKNOWN,
    val isSelf: Boolean = false,
    val isGateway: Boolean = false,
    /** Puertos abiertos (TCP) y servicios UDP que respondieron, ordenados por protocolo y puerto. */
    val ports: List<PortObservation> = emptyList(),
    /** Nulo si el host aún no se ha escaneado. */
    val portSummary: PortSummary? = null,
    /** Sistema operativo inferido (FR-FP-04), p. ej. "Linux", "Windows", "RouterOS". */
    val os: String? = null,
    /** Comprobaciones automáticas de configuración (FR-INT-16); nulo si no se hicieron. */
    val checks: DeviceChecks? = null,
) {
    val openPorts: List<PortObservation> get() = ports.filter { it.state == PortState.OPEN }

    /** Nombre más legible disponible, en orden de preferencia; nulo si solo se conoce la IP. */
    val displayName: String?
        get() = upnp?.friendlyName?.takeIf { it.isNotBlank() }
            ?: services.firstNotNullOfOrNull { it.instance?.takeIf(String::isNotBlank) }
            ?: names.firstOrNull { it.source == NameSource.MDNS }?.name?.removeSuffix(".local")
            ?: names.firstOrNull { it.source == NameSource.NETBIOS }?.name
            ?: names.firstOrNull()?.name

    /** Fabricante y modelo combinados, si se conocen. */
    val vendorModel: String?
        get() {
            val vendor = upnp?.manufacturer ?: txt["manufacturer"] ?: txt["usb_MFG"]
            val model = upnp?.modelName ?: txt["md"] ?: txt["model"] ?: txt["ty"] ?: txt["am"]
            listOfNotNull(vendor, model).distinct().joinToString(" ").ifBlank { null }?.let { return it }
            // Si no hay UPnP ni mDNS, el producto de un servicio que identifica al equipo (web del router, impresora…).
            return ports.mapNotNull { it.fingerprint }
                .filter { it.deviceType != null && it.confidence != Confidence.LOW && it.product != null }
                .maxByOrNull { it.confidence.ordinal }
                ?.product
        }
}
