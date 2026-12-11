// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol

/** Tipo de interacción que la app ofrece para un servicio (SPEC-001 FR-INT-01). */
enum class InteractionKind { WEB, FTP, RTSP, SNMP, MQTT, UPNP_IGD, ONVIF, NETBIOS, MDNS, CAST, SHELLY, ESPHOME, TELNET, SSH, IPP, DNS, NFS, TCP, SMB }

/** Kinds que solo existen como comprobación automática, sin pantalla propia (D-53). */
val CHECK_ONLY_KINDS = setOf(InteractionKind.IPP, InteractionKind.DNS, InteractionKind.NFS)

/** Una acción concreta sobre un servicio: qué cliente abrir, contra qué host y puerto. */
data class Interaction(
    val kind: InteractionKind,
    val host: Ipv4Address,
    val port: Int,
    /** El servicio usa TLS (solo afecta a [InteractionKind.WEB]). */
    val secure: Boolean = false,
    /** Datos del escaneo útiles para el cliente, p. ej. los tipos mDNS ya vistos. */
    val hints: List<String> = emptyList(),
) {
    /** URL para el navegador (FR-INT-02); se omite el puerto si es el estándar del esquema. */
    val webUrl: String
        get() {
            val scheme = if (secure) "https" else "http"
            val defaultPort = if (secure) HTTPS_PORT else HTTP_PORT
            return "$scheme://$host" + (if (port == defaultPort) "" else ":$port") + "/"
        }

    private companion object {
        const val HTTP_PORT = 80
        const val HTTPS_PORT = 443
    }
}

/**
 * Decide qué servicios abiertos admiten interacción (FR-INT-01). Manda la identificación del servicio
 * (FR-FP-03); si no la hay, se usa el nombre habitual del puerto en el catálogo.
 */
object InteractiveServices {
    private const val SNMP_PORT = 161
    private val TELNET_PORTS = setOf(23, 2323)
    /** Nombres del catálogo de servicios que van siempre sobre TLS (no se ofrece terminal TCP). */
    private val TLS_NAMES = setOf("imaps", "pop3s", "smtps", "submissions", "ldaps", "ftps", "ircs", "nntps")
    private val SSH_PORTS = setOf(22, 2222)

    /** Nombres del catálogo de puertos que son interfaces web aunque no empiecen por "http". */
    private val WEB_NAMES = setOf(
        "webmin", "home-assistant", "kibana", "synology-https", "plex", "minidlna", "ipp", "elasticsearch",
    )

    private const val SSDP_PORT = 1900
    private const val ONVIF_DEFAULT_PORT = 80
    private val ONVIF_PORTS = listOf(80, 8000, 8080, 2020, 8899, 5000)

    fun forHost(host: Host): List<Interaction> = forDevice(host) + host.openPorts.flatMap { forPort(host.ip, it) }

    /**
     * Acciones de dispositivo, que no dependen de un puerto escaneado (FR-INT-01, D-45): UPnP IGD en la
     * puerta de enlace o si el equipo se anuncia como IGD; ONVIF en las cámaras.
     */
    fun forDevice(host: Host): List<Interaction> = buildList {
        val igd = host.upnp?.deviceType?.contains("InternetGatewayDevice", ignoreCase = true) == true
        if (igd || host.isGateway) add(Interaction(InteractionKind.UPNP_IGD, host.ip, SSDP_PORT))
        val open = host.openPorts.filter { it.protocol == Protocol.TCP }
        val rtsp = open.any { forPort(host.ip, it).any { i -> i.kind == InteractionKind.RTSP } }
        val camera = host.deviceType == DeviceType.CAMERA || host.services.any { it.type.startsWith("_onvif") } || rtsp
        if (camera) {
            val port = ONVIF_PORTS.firstOrNull { p -> open.any { it.port == p } } ?: ONVIF_DEFAULT_PORT
            add(Interaction(InteractionKind.ONVIF, host.ip, port))
        }
        val udp = host.openPorts.filter { it.protocol == Protocol.UDP }.map { it.port }.toSet()
        val tcp = open.map { it.port }.toSet()
        fun announced(prefix: String) = host.services.firstOrNull { it.type.startsWith(prefix) }

        if (DiscoveryMethod.NETBIOS in host.methods || host.netbiosGroup != null || NETBIOS_NS in udp || NETBIOS_SSN in tcp) {
            add(Interaction(InteractionKind.NETBIOS, host.ip, NETBIOS_NS))
        }
        if (DiscoveryMethod.MDNS in host.methods || host.services.isNotEmpty() || MDNS_PORT in udp) {
            add(Interaction(InteractionKind.MDNS, host.ip, MDNS_PORT, hints = host.services.map { it.type }.distinct()))
        }
        val cast = announced("_googlecast.")
        if (cast != null || (CAST_PORT in tcp && host.deviceType == DeviceType.TV)) {
            add(Interaction(InteractionKind.CAST, host.ip, CAST_PORT))
        }
        val shelly = announced("_shelly.")
        val shellyWeb = open.firstOrNull { it.fingerprint?.extraInfo?.contains("Shelly", ignoreCase = true) == true }
        if (shelly != null || shellyWeb != null) {
            add(Interaction(InteractionKind.SHELLY, host.ip, shelly?.port ?: shellyWeb?.port ?: HTTP_PORT))
        }
        val esphome = announced("_esphomelib.")
        if (esphome != null || ESPHOME_PORT in tcp) {
            add(Interaction(InteractionKind.ESPHOME, host.ip, esphome?.port ?: ESPHOME_PORT))
        }
    }

    /**
     * Comprobaciones sin cliente interactivo (FR-INT-18..20, D-53): impresoras IPP, DNS de la puerta de
     * enlace y rpcbind/NFS. No aparecen en [forHost].
     */
    fun forChecks(host: Host): List<Interaction> = buildList {
        val tcp = host.openPorts.filter { it.protocol == Protocol.TCP }
        val ippAnnounced = host.services.firstOrNull { it.type.startsWith("_ipp.") }
        val ippPort = tcp.firstOrNull { p ->
            val service = (p.fingerprint?.service ?: p.serviceHint)?.lowercase()
            p.port == IPP_PORT || service == "ipp"
        }?.port ?: ippAnnounced?.port?.takeIf { it in 1..65535 }
        if (ippPort != null) add(Interaction(InteractionKind.IPP, host.ip, ippPort))
        if (host.isGateway) add(Interaction(InteractionKind.DNS, host.ip, DNS_PORT))
        if (tcp.any { it.port == RPCBIND_PORT || it.port == NFS_PORT }) add(Interaction(InteractionKind.NFS, host.ip, RPCBIND_PORT))
    }

    private const val SMB_PORT = 445
    private const val IPP_PORT = 631
    private const val DNS_PORT = 53
    private const val RPCBIND_PORT = 111
    private const val NFS_PORT = 2049
    private const val NETBIOS_NS = 137
    private const val NETBIOS_SSN = 139
    private const val MDNS_PORT = 5353
    private const val CAST_PORT = 8008
    private const val HTTP_PORT = 80
    private const val ESPHOME_PORT = 6053

    fun forPort(host: Ipv4Address, port: PortObservation): List<Interaction> {
        if (port.state != PortState.OPEN) return emptyList()
        val fp = port.fingerprint
        val service = (fp?.service ?: port.serviceHint)?.lowercase().orEmpty()
        val base = service.removeSuffix("/tls")
        val tls = fp?.tls != null || service.endsWith("/tls") || base == "https" || base.startsWith("https-") ||
            base == "synology-https" || base.endsWith("-tls") || base in TLS_NAMES
        val kind = when (port.protocol) {
            Protocol.UDP -> InteractionKind.SNMP.takeIf { base == "snmp" || (service.isEmpty() && port.port == SNMP_PORT) }
            Protocol.TCP -> when {
                base.startsWith("http") || base in WEB_NAMES -> InteractionKind.WEB
                base == "ftp" && !tls -> InteractionKind.FTP
                base.startsWith("rtsp") && !tls -> InteractionKind.RTSP
                base == "mqtt" && !tls -> InteractionKind.MQTT
                base == "telnet" || base == "telnet-alt" || (service.isEmpty() && port.port in TELNET_PORTS) -> InteractionKind.TELNET
                base == "ssh" || (service.isEmpty() && port.port in SSH_PORTS) -> InteractionKind.SSH
                // SMB 2/3 directo sobre TCP (FR-INT-23); el 139 (NetBIOS) no lo admite el cliente.
                port.port == SMB_PORT && (base == "smb" || base == "microsoft-ds" || service.isEmpty()) -> InteractionKind.SMB
                // Cualquier otro puerto TCP abierto sin TLS: terminal de texto genérico (FR-INT-21). Con TLS
                // solo se verían bytes cifrados.
                else -> InteractionKind.TCP.takeIf { !tls }
            }
        } ?: return emptyList()
        return listOf(Interaction(kind, host, port.port, secure = kind == InteractionKind.WEB && tls))
    }
}
