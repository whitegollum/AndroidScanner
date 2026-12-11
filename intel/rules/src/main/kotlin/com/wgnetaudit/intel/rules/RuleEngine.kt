// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.rules

import com.wgnetaudit.core.common.net.AddressRanges
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.audit.WifiObservation
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.DeviceChecks
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.discovery.UpnpMappingObservation
import com.wgnetaudit.core.model.discovery.NfsExportObservation
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.model.vuln.CvssSeverity
import com.wgnetaudit.core.model.vuln.MatchConfidence

/** Todo lo que necesitan las reglas: resultado del escaneo y contexto de la red. */
data class AuditInput(
    val hosts: List<Host>,
    val gateway: Ipv4Address?,
    val dnsServers: List<Ipv4Address>,
    val wifi: WifiObservation?,
    val nowMillis: Long = System.currentTimeMillis(),
    /** IP → identidad estable (§7.3): las claves de los hallazgos no dependen de la IP (D-29). */
    val identities: Map<Ipv4Address, String> = emptyMap(),
    /** Dispositivos que no estaban en el inventario de la red (FR-DISC-06). */
    val newDevices: Set<Ipv4Address> = emptySet(),
    /** El escaneo terminó entero: solo entonces "no hay más equipos" significa algo (FR-WIFI-06). */
    val discoveryComplete: Boolean = false,
)

/** Identificadores de regla (SPEC-001 FR-RISK-01, FR-WIFI). Los textos están en recursos con este nombre. */
object RuleIds {
    const val WIFI_OPEN = "wifi_open"
    const val WIFI_WEP = "wifi_wep"
    const val WIFI_TKIP = "wifi_tkip"
    const val WIFI_WPS = "wifi_wps"
    const val WIFI_TRANSITION = "wifi_transition"
    const val WIFI_TWIN = "wifi_twin"
    const val WIFI_ISOLATION = "wifi_isolation"
    const val ROUTER_HTTP_ADMIN = "router_http_admin"
    const val UPNP_IGD = "upnp_igd"
    const val DNS_UNKNOWN = "dns_unknown"
    const val SVC_TELNET = "svc_telnet"
    const val SVC_FTP = "svc_ftp"
    const val SVC_SMBV1 = "svc_smbv1"
    const val SVC_SMB_EXPOSED = "svc_smb_exposed"
    const val SVC_RDP = "svc_rdp"
    const val SVC_VNC = "svc_vnc"
    const val SVC_VNC_NOAUTH = "svc_vnc_noauth"
    const val SVC_DB_EXPOSED = "svc_db_exposed"
    const val SVC_REDIS_NOAUTH = "svc_redis_noauth"
    const val SVC_MQTT_NOAUTH = "svc_mqtt_noauth"
    const val SVC_RTSP = "svc_rtsp"
    const val SVC_SNMP_PUBLIC = "svc_snmp_public"
    const val SVC_ADB = "svc_adb"
    const val SVC_DOCKER_API = "svc_docker_api"
    const val TLS_LEGACY = "tls_legacy"
    const val TLS_CERT_EXPIRED = "tls_cert_expired"
    const val TLS_CERT_WEAK = "tls_cert_weak"
    const val VULN_KEV = "vuln_kev"
    const val VULN_CVES = "vuln_cves"
    const val INV_NEW_DEVICE = "inv_new_device"
    const val UPNP_PORT_EXPOSED = "upnp_port_exposed"
    const val UPNP_MAPPINGS = "upnp_mappings"
    const val IOT_SHELLY_NOAUTH = "iot_shelly_noauth"
    const val IOT_ESPHOME_PLAIN = "iot_esphome_plain"
    const val CAM_ONVIF_OPEN = "cam_onvif_open"
    const val NETBIOS_USERS = "netbios_users"
    const val CAST_INFO = "cast_info"
    const val PRN_IPP_PLAIN = "prn_ipp_plain"
    const val DNS_NO_REBIND = "dns_no_rebind"
    const val DNS_NO_DNSSEC = "dns_no_dnssec"
    const val NFS_EXPORT_WORLD = "nfs_export_world"
    const val NFS_EXPORTS = "nfs_exports"

    val ALL = listOf(
        WIFI_OPEN, WIFI_WEP, WIFI_TKIP, WIFI_WPS, WIFI_TRANSITION, WIFI_TWIN, ROUTER_HTTP_ADMIN, UPNP_IGD, DNS_UNKNOWN,
        SVC_TELNET, SVC_FTP, SVC_SMBV1, SVC_SMB_EXPOSED, SVC_RDP, SVC_VNC, SVC_VNC_NOAUTH, SVC_DB_EXPOSED,
        SVC_REDIS_NOAUTH, SVC_MQTT_NOAUTH, SVC_RTSP, SVC_SNMP_PUBLIC, SVC_ADB, SVC_DOCKER_API, TLS_LEGACY,
        TLS_CERT_EXPIRED, TLS_CERT_WEAK, VULN_KEV, VULN_CVES, INV_NEW_DEVICE,
        UPNP_PORT_EXPOSED, UPNP_MAPPINGS, IOT_SHELLY_NOAUTH, IOT_ESPHOME_PLAIN, CAM_ONVIF_OPEN, NETBIOS_USERS, CAST_INFO,
        WIFI_ISOLATION, PRN_IPP_PLAIN, DNS_NO_REBIND, DNS_NO_DNSSEC, NFS_EXPORT_WORLD, NFS_EXPORTS,
    )
}

/**
 * Motor de reglas declarativas (SPEC-001 FR-RISK-01): convierte el resultado del escaneo en hallazgos.
 * Ninguna regla hace tráfico de red: solo interpretan lo ya observado.
 */
object RuleEngine {

    fun evaluate(input: AuditInput): List<Finding> = buildList {
        addAll(wifiRules(input.wifi))
        addAll(networkRules(input))
        isolationRule(input)?.let(::add)
        for (host in input.hosts) {
            val identity = input.identities[host.ip] ?: host.ip.toString()
            val hostFindings = hostRules(host, host.ip == input.gateway, input.nowMillis).map { f ->
                f.copy(key = listOfNotNull(f.ruleId, identity, f.port?.let { "$it/${f.protocol?.name?.lowercase()}" }).joinToString("|"))
            }
            addAll(hostFindings)
            if (host.ip in input.newDevices && !host.isSelf) {
                // Nuevo: informativo, o medio si además expone algo de riesgo alto (FR-DISC-06).
                val risky = hostFindings.any { it.severity <= FindingSeverity.HIGH }
                add(
                    Finding(
                        key = "${RuleIds.INV_NEW_DEVICE}|$identity", ruleId = RuleIds.INV_NEW_DEVICE,
                        severity = if (risky) FindingSeverity.MEDIUM else FindingSeverity.INFO, confidence = Confidence.HIGH,
                        hostIp = host.ip, args = listOf(host.displayName ?: host.ip.toString()),
                    ),
                )
            }
        }
    }.distinctBy { it.key }.sortedWith(compareBy({ it.severity.ordinal }, { it.hostIp }, { it.port ?: 0 }))

    // --- Wi-Fi (FR-WIFI-01..03) ---------------------------------------------------------------

    /**
     * Posible aislamiento de clientes (FR-WIFI-06): conectado por Wi-Fi, escaneo completo y ningún equipo
     * aparte de la puerta de enlace y el teléfono. No se distingue de una red sin más equipos: confianza baja.
     */
    private fun isolationRule(input: AuditInput): Finding? {
        if (!input.discoveryComplete || input.wifi?.connected == null) return null
        val gateway = input.hosts.firstOrNull { it.isGateway } ?: return null
        if (input.hosts.any { !it.isSelf && !it.isGateway }) return null
        return Finding(
            key = RuleIds.WIFI_ISOLATION, ruleId = RuleIds.WIFI_ISOLATION, severity = FindingSeverity.INFO, confidence = Confidence.LOW,
            hostIp = gateway.ip, args = listOf(input.wifi.connected?.ssid.orEmpty()),
        )
    }

    private fun wifiRules(wifi: WifiObservation?): List<Finding> {
        val connected = wifi?.connected ?: return emptyList()
        val own = connected.bssid?.let { b -> wifi.accessPoints.firstOrNull { it.bssid.equals(b, ignoreCase = true) } }
        val profile = own?.let { WifiSecurityProfile.parse(it.capabilities) }
        val security = profile?.security?.takeIf { it != WifiSecurity.UNKNOWN } ?: connected.security
        val ssid = connected.ssid.orEmpty()
        return buildList {
            when (security) {
                WifiSecurity.OPEN -> add(wifi(RuleIds.WIFI_OPEN, FindingSeverity.CRITICAL, ssid))
                WifiSecurity.WEP -> add(wifi(RuleIds.WIFI_WEP, FindingSeverity.CRITICAL, ssid))
                WifiSecurity.WPA_PSK -> add(wifi(RuleIds.WIFI_TKIP, FindingSeverity.HIGH, ssid))
                WifiSecurity.WPA2_WPA3_TRANSITION -> add(wifi(RuleIds.WIFI_TRANSITION, FindingSeverity.LOW, ssid))
                else -> if (profile?.tkip == true) add(wifi(RuleIds.WIFI_TKIP, FindingSeverity.HIGH, ssid))
            }
            if (profile?.wps == true) add(wifi(RuleIds.WIFI_WPS, FindingSeverity.MEDIUM, ssid))

            // Gemela: mismo nombre, otro punto de acceso con seguridad más débil (FR-WIFI-03).
            if (ssid.isNotEmpty() && profile != null) {
                val twins = wifi.accessPoints.filter { ap ->
                    ap.ssid == ssid && !ap.bssid.equals(connected.bssid, ignoreCase = true) &&
                        WEAKNESS.getValue(WifiSecurityProfile.parse(ap.capabilities).security) > WEAKNESS.getValue(profile.security)
                }
                if (twins.isNotEmpty()) {
                    add(
                        Finding(
                            key = RuleIds.WIFI_TWIN, ruleId = RuleIds.WIFI_TWIN, severity = FindingSeverity.MEDIUM,
                            confidence = Confidence.MEDIUM, args = listOf(ssid, twins.size.toString()),
                            evidence = twins.joinToString("\n") { "${it.bssid} ${it.capabilities}" },
                        ),
                    )
                }
            }
        }
    }

    private fun wifi(rule: String, severity: FindingSeverity, ssid: String) =
        Finding(key = rule, ruleId = rule, severity = severity, confidence = Confidence.HIGH, args = listOf(ssid))

    /** Cuanto mayor, más débil. */
    private val WEAKNESS = mapOf(
        WifiSecurity.WPA3_ENTERPRISE to 0, WifiSecurity.WPA3_SAE to 0, WifiSecurity.ENTERPRISE to 1,
        WifiSecurity.WPA2_WPA3_TRANSITION to 1, WifiSecurity.WPA2_PSK to 2, WifiSecurity.OWE to 3,
        WifiSecurity.WPA_PSK to 4, WifiSecurity.WEP to 5, WifiSecurity.OPEN to 6, WifiSecurity.OTHER to 2,
        WifiSecurity.UNKNOWN to 2,
    )

    // --- Red ------------------------------------------------------------------------------------

    private fun networkRules(input: AuditInput): List<Finding> = buildList {
        // DNS que no es el router ni un resolutor público conocido (FR-WIFI-05).
        val unknown = input.dnsServers.filter { it != input.gateway && !AddressRanges.isAuditable(it) && it.toString() !in KNOWN_RESOLVERS }
        if (unknown.isNotEmpty()) {
            add(
                Finding(
                    key = RuleIds.DNS_UNKNOWN, ruleId = RuleIds.DNS_UNKNOWN, severity = FindingSeverity.INFO,
                    confidence = Confidence.LOW, args = listOf(unknown.joinToString(", ")),
                ),
            )
        }
    }

    private val KNOWN_RESOLVERS = setOf(
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
        "94.140.14.14", "94.140.15.15", "76.76.2.0", "76.76.10.0",
    )

    // --- Por dispositivo ------------------------------------------------------------------------

    private fun hostRules(host: Host, isGateway: Boolean, now: Long): List<Finding> = buildList {
        if (isGateway) {
            gatewayHttpAdmin(host)?.let(::add)
        }
        if (host.upnp?.deviceType?.contains("InternetGatewayDevice", ignoreCase = true) == true) {
            add(finding(RuleIds.UPNP_IGD, FindingSeverity.MEDIUM, host, null, Confidence.HIGH))
        }
        for (port in host.ports) addAll(portRules(host, port, isGateway, now))
        host.checks?.let { addAll(checkRules(host, it)) }
    }

    /** Resultados de las comprobaciones automáticas de configuración (FR-INT-16). */
    private fun checkRules(host: Host, c: DeviceChecks): List<Finding> = buildList {
        val active = c.upnpMappings.orEmpty().filter { it.enabled }
        active.filter { it.sensitive }.forEach { m ->
            add(
                finding(
                    RuleIds.UPNP_PORT_EXPOSED, FindingSeverity.HIGH, host, null, Confidence.HIGH,
                    listOf("${m.protocol} ${m.externalPort}", "${m.internalClient}:${m.internalPort}", m.description.orEmpty().ifBlank { "—" }),
                    evidence = mappingText(m),
                ).copy(port = m.externalPort, protocol = if (m.protocol.equals("UDP", ignoreCase = true)) Protocol.UDP else Protocol.TCP),
            )
        }
        val others = active.filterNot { it.sensitive }
        if (others.isNotEmpty()) {
            add(
                finding(
                    RuleIds.UPNP_MAPPINGS, if (others.any { it.permanent }) FindingSeverity.MEDIUM else FindingSeverity.LOW, host, null, Confidence.HIGH,
                    listOf(others.size.toString(), others.joinToString(", ") { "${it.protocol} ${it.externalPort} → ${it.internalClient}:${it.internalPort}" }.take(MAX_ARG)),
                    evidence = others.joinToString("\n", transform = ::mappingText),
                ),
            )
        }
        if (c.shellyAuthDisabled == true) {
            add(finding(RuleIds.IOT_SHELLY_NOAUTH, FindingSeverity.HIGH, host, null, Confidence.HIGH, listOf(c.shellyModel ?: "Shelly")))
        }
        if (c.esphomeEncrypted == false) {
            add(finding(RuleIds.IOT_ESPHOME_PLAIN, FindingSeverity.MEDIUM, host, null, Confidence.HIGH, listOf(c.esphomeVersion ?: "?")))
        }
        if (c.onvifOpenInfo == true) {
            add(finding(RuleIds.CAM_ONVIF_OPEN, FindingSeverity.MEDIUM, host, null, Confidence.HIGH, listOf(c.onvifModel?.ifBlank { null } ?: "ONVIF")))
        }
        c.netbiosUsers?.takeIf { it.isNotEmpty() }?.let { users ->
            add(finding(RuleIds.NETBIOS_USERS, FindingSeverity.LOW, host, null, Confidence.MEDIUM, listOf(users.joinToString(", "))))
        }
        c.castSsid?.takeIf { it.isNotBlank() }?.let { ssid ->
            add(finding(RuleIds.CAST_INFO, FindingSeverity.INFO, host, null, Confidence.HIGH, listOf(c.castName ?: "Cast", ssid)))
        }
        if (c.ippSecure == false) {
            add(finding(RuleIds.PRN_IPP_PLAIN, FindingSeverity.LOW, host, null, Confidence.HIGH, listOf(c.ippModel ?: c.ippName ?: "IPP")))
        }
        if (c.dnsRebindProtected == false) {
            add(finding(RuleIds.DNS_NO_REBIND, FindingSeverity.MEDIUM, host, null, Confidence.HIGH, listOf(c.dnsVersion ?: "DNS")))
        }
        if (c.dnsDnssecValidates == false) {
            add(finding(RuleIds.DNS_NO_DNSSEC, FindingSeverity.LOW, host, null, Confidence.HIGH, listOf(c.dnsVersion ?: "DNS")))
        }
        c.nfsExports?.takeIf { it.isNotEmpty() }?.let { exports ->
            val (world, restricted) = exports.partition { it.world }
            if (world.isNotEmpty()) {
                add(
                    finding(
                        RuleIds.NFS_EXPORT_WORLD, FindingSeverity.HIGH, host, null, Confidence.HIGH,
                        listOf(world.joinToString(", ") { it.path }.take(MAX_ARG)),
                        evidence = world.joinToString("\n", transform = ::exportText),
                    ),
                )
            }
            if (restricted.isNotEmpty()) {
                add(
                    finding(
                        RuleIds.NFS_EXPORTS, FindingSeverity.LOW, host, null, Confidence.HIGH,
                        listOf(restricted.size.toString(), restricted.joinToString(", ") { it.path }.take(MAX_ARG)),
                        evidence = restricted.joinToString("\n", transform = ::exportText),
                    ),
                )
            }
        }
    }

    private fun exportText(e: NfsExportObservation) = "${e.path} → " + e.clients.ifEmpty { listOf("*") }.joinToString(", ")

    private fun mappingText(m: UpnpMappingObservation) =
        "${m.protocol} ${m.externalPort} → ${m.internalClient}:${m.internalPort}" +
            (m.description?.let { " ($it)" } ?: "") + if (m.permanent) " [permanente]" else ""

    private fun gatewayHttpAdmin(host: Host): Finding? {
        val tcp = host.openPorts.filter { it.protocol == Protocol.TCP }
        val http = tcp.firstOrNull { p ->
            val service = p.fingerprint?.service ?: p.serviceHint
            p.port in setOf(80, 8080, 8000) && (service == "http" || service == "http-proxy" || service == "http-alt")
        } ?: return null
        // Si el puerto HTTP solo redirige a HTTPS, no es una interfaz en claro.
        val evidence = http.fingerprint?.evidence.orEmpty()
        if (Regex("(?is)^HTTP/1\\.[01] 30[1278].*?\\r?\\nLocation:\\s*https://").containsMatchIn(evidence)) return null
        return finding(RuleIds.ROUTER_HTTP_ADMIN, FindingSeverity.MEDIUM, host, http, Confidence.MEDIUM, listOf(http.port.toString()))
    }

    private fun portRules(host: Host, port: PortObservation, isGateway: Boolean, now: Long): List<Finding> = buildList {
        if (port.state != com.wgnetaudit.core.model.discovery.PortState.OPEN) return@buildList
        val fp = port.fingerprint
        val service = (fp?.service ?: port.serviceHint).orEmpty().lowercase()
        val extra = fp?.extraInfo.orEmpty()
        val product = fp?.productVersion ?: fp?.service ?: port.serviceHint ?: port.label

        if (port.protocol == Protocol.UDP) {
            if (port.port == SNMP && port.detail?.contains("community public") == true) {
                add(finding(RuleIds.SVC_SNMP_PUBLIC, if (isGateway) FindingSeverity.HIGH else FindingSeverity.MEDIUM, host, port, Confidence.HIGH, evidence = port.detail))
            }
            // CVEs del DNS del router identificado por la comprobación (FR-INT-19).
            addAll(vulnerabilityRules(host, port, product))
            return@buildList
        }

        when {
            service.startsWith("telnet") || (port.port in setOf(23, 2323) && fp == null) ->
                add(finding(RuleIds.SVC_TELNET, FindingSeverity.HIGH, host, port, Confidence.HIGH))
            service == "ftp" || (port.port == 21 && fp == null) ->
                add(finding(RuleIds.SVC_FTP, if (isGateway) FindingSeverity.HIGH else FindingSeverity.MEDIUM, host, port, Confidence.HIGH))
            port.port == 5555 ->
                add(finding(RuleIds.SVC_ADB, FindingSeverity.HIGH, host, port, Confidence.MEDIUM))
            port.port == 3389 || service == "ms-wbt-server" ->
                add(finding(RuleIds.SVC_RDP, FindingSeverity.MEDIUM, host, port, Confidence.HIGH))
        }
        if (service == "vnc" || port.port in 5900..5910) {
            if (NO_AUTH_VNC in extra) {
                add(finding(RuleIds.SVC_VNC_NOAUTH, FindingSeverity.CRITICAL, host, port, Confidence.HIGH, evidence = extra))
            } else {
                add(finding(RuleIds.SVC_VNC, FindingSeverity.MEDIUM, host, port, Confidence.HIGH))
            }
        }
        if (service == "smb" || port.port == 445 || port.port == 139) {
            if (SMB1 in extra) {
                add(finding(RuleIds.SVC_SMBV1, FindingSeverity.HIGH, host, port, Confidence.HIGH))
            } else if (port.port == 445 || port.port == 139) {
                add(finding(RuleIds.SVC_SMB_EXPOSED, if (host.deviceType == DeviceType.NAS) FindingSeverity.INFO else FindingSeverity.LOW, host, port, Confidence.HIGH))
            }
        }
        when {
            service == "redis" && NO_AUTH in extra ->
                add(finding(RuleIds.SVC_REDIS_NOAUTH, FindingSeverity.CRITICAL, host, port, Confidence.HIGH, evidence = extra))
            service == "mqtt" && ANON_MQTT in extra ->
                add(finding(RuleIds.SVC_MQTT_NOAUTH, FindingSeverity.HIGH, host, port, Confidence.HIGH))
            fp?.product == DOCKER_API || port.port == 2375 ->
                add(finding(RuleIds.SVC_DOCKER_API, FindingSeverity.CRITICAL, host, port, if (fp?.product == DOCKER_API) Confidence.HIGH else Confidence.MEDIUM))
            service in DB_SERVICES || port.port in DB_PORTS ->
                add(finding(RuleIds.SVC_DB_EXPOSED, FindingSeverity.HIGH, host, port, Confidence.HIGH, listOf(product)))
        }
        if (service.startsWith("rtsp") || port.port in setOf(554, 8554)) {
            add(finding(RuleIds.SVC_RTSP, FindingSeverity.MEDIUM, host, port, Confidence.MEDIUM))
        }

        fp?.tls?.let { tls ->
            if (tls.legacyVersionsAccepted.isNotEmpty()) {
                add(finding(RuleIds.TLS_LEGACY, FindingSeverity.LOW, host, port, Confidence.HIGH, listOf(tls.legacyVersionsAccepted.joinToString("/"))))
            }
            tls.certificate?.let { cert ->
                if (cert.isExpired(now)) add(finding(RuleIds.TLS_CERT_EXPIRED, FindingSeverity.LOW, host, port, Confidence.HIGH))
                val weak = listOfNotNull(
                    cert.keyBits?.takeIf { cert.keyAlgorithm.equals("RSA", true) && it < MIN_RSA_BITS }?.let { "RSA $it bits" },
                    cert.signatureAlgorithm.takeIf { it.contains("SHA1", true) || it.contains("MD5", true) },
                )
                if (weak.isNotEmpty()) add(finding(RuleIds.TLS_CERT_WEAK, FindingSeverity.LOW, host, port, Confidence.HIGH, listOf(weak.joinToString(", "))))
            }
        }

        addAll(vulnerabilityRules(host, port, product))
    }

    private fun vulnerabilityRules(host: Host, port: PortObservation, product: String): List<Finding> = buildList {
        port.vulnerabilities?.let { report ->
            val affecting = report.affecting
            val kev = affecting.filter { it.cve.kev != null }
            if (kev.isNotEmpty()) {
                add(
                    finding(
                        RuleIds.VULN_KEV, FindingSeverity.CRITICAL, host, port, confidenceOf(kev.map { it.confidence }),
                        listOf(product, kev.joinToString(", ") { it.cve.id }), cves = kev.map { it.cve.id },
                    ),
                )
            }
            if (affecting.isNotEmpty()) {
                val worst = affecting.minOf { it.cve.severity.ordinal }.let { CvssSeverity.entries[it] }
                add(
                    finding(
                        RuleIds.VULN_CVES, severityOf(worst), host, port, confidenceOf(affecting.map { it.confidence }),
                        listOf(affecting.size.toString(), product), cves = affecting.map { it.cve.id },
                        cwes = affecting.flatMap { it.cve.cwes }.distinct(),
                    ),
                )
            }
        }
    }

    private fun severityOf(cvss: CvssSeverity) = when (cvss) {
        CvssSeverity.CRITICAL -> FindingSeverity.CRITICAL
        CvssSeverity.HIGH -> FindingSeverity.HIGH
        CvssSeverity.MEDIUM -> FindingSeverity.MEDIUM
        CvssSeverity.LOW -> FindingSeverity.LOW
        CvssSeverity.NONE, CvssSeverity.UNKNOWN -> FindingSeverity.LOW
    }

    /** Confianza del hallazgo según la mejor coincidencia (FR-VULN-05). */
    private fun confidenceOf(matches: List<MatchConfidence>) =
        if (matches.any { it == MatchConfidence.CONFIRMED_VERSION }) Confidence.HIGH else Confidence.MEDIUM

    private fun finding(
        rule: String,
        severity: FindingSeverity,
        host: Host,
        port: PortObservation?,
        confidence: Confidence,
        args: List<String> = emptyList(),
        evidence: String? = null,
        cves: List<String> = emptyList(),
        cwes: List<String> = emptyList(),
    ) = Finding(
        key = listOfNotNull(rule, host.ip.toString(), port?.label).joinToString("|"),
        ruleId = rule,
        severity = severity,
        confidence = confidence,
        hostIp = host.ip,
        port = port?.port,
        protocol = port?.protocol,
        args = args,
        evidence = evidence,
        cves = cves,
        cwes = cwes,
    )

    // Marcas que pone la base de firmas en extraInfo (ver tools/gen_signatures.py y BinaryDecoders).
    internal const val SMB1 = "admite SMBv1"
    internal const val NO_AUTH_VNC = "1 (None)"
    internal const val NO_AUTH = "responde sin autenticación"
    internal const val ANON_MQTT = "acepta conexiones anónimas"
    internal const val DOCKER_API = "Docker Engine API"

    private const val SNMP = 161
    private const val MAX_ARG = 300
    private const val MIN_RSA_BITS = 2048
    private val DB_SERVICES = setOf("mysql", "postgresql", "mongodb", "redis", "memcached", "elasticsearch", "ms-sql")
    private val DB_PORTS = setOf(3306, 5432, 27017, 6379, 11211, 9200, 1433)
}
