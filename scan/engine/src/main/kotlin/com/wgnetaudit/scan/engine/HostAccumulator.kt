// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.AddressScope
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.discovery.AnnouncedService
import com.wgnetaudit.core.model.discovery.DeviceTypeClassifier
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.OsClassifier
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortSummary
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.vuln.VulnerabilityReport
import com.wgnetaudit.core.model.discovery.UpnpInfo
import com.wgnetaudit.scan.discovery.DiscoveryHit

/**
 * Combina las pistas de todos los descubridores en un [Host] por IP. No es seguro entre hilos:
 * el orquestador lo protege con un mutex.
 */
class HostAccumulator(
    private val scope: AddressScope,
    private val self: Ipv4Address,
    private val gateway: Ipv4Address?,
) {
    private val hosts = LinkedHashMap<Ipv4Address, Host>()

    init {
        apply(DiscoveryHit.Alive(self, DiscoveryMethod.SELF))
        // La puerta de enlace es la ruta por defecto: está viva por definición.
        gateway?.let { apply(DiscoveryHit.Alive(it, DiscoveryMethod.GATEWAY)) }
    }

    val aliveIps: Set<Ipv4Address> get() = hosts.keys.toSet()

    /** Reanudación (§9.4): parte de los hosts ya descubiertos en el escaneo interrumpido. */
    fun seed(previous: List<Host>) {
        previous.filter { it.ip in scope }.forEach { hosts[it.ip] = it }
    }

    fun snapshot(): List<Host> = hosts.values.sortedBy { it.ip }

    fun rttOf(ip: Ipv4Address): Double? = hosts[ip]?.rttMs

    /** Añade un puerto abierto o un servicio UDP que respondió. */
    fun addPort(ip: Ipv4Address, port: PortObservation): Boolean = update(ip) { host ->
        if (host.ports.any { it.port == port.port && it.protocol == port.protocol }) {
            host
        } else {
            host.copy(ports = (host.ports + port).sortedWith(compareBy({ it.protocol }, { it.port })))
        }
    }

    /** Sustituye un puerto ya conocido por su versión identificada (M3). */
    fun setFingerprint(ip: Ipv4Address, port: PortObservation): Boolean = update(ip) { host ->
        host.copy(ports = host.ports.map { if (it.port == port.port && it.protocol == port.protocol) port else it })
    }

    fun setChecks(ip: Ipv4Address, checks: com.wgnetaudit.core.model.discovery.DeviceChecks): Boolean = update(ip) { host ->
        CheckFingerprints.apply(host.copy(checks = host.checks?.merge(checks) ?: checks), checks)
    }

    fun setVulnerabilities(ip: Ipv4Address, port: Int, report: VulnerabilityReport, protocol: Protocol = Protocol.TCP): Boolean = update(ip) { host ->
        host.copy(ports = host.ports.map { if (it.port == port && it.protocol == protocol) it.copy(vulnerabilities = report) else it })
    }

    fun setTcpSummary(ip: Ipv4Address, summary: PortSummary): Boolean = update(ip) { host ->
        val previous = host.portSummary ?: PortSummary()
        host.copy(portSummary = previous.copy(tcpScanned = summary.tcpScanned, tcpClosed = summary.tcpClosed, tcpFiltered = summary.tcpFiltered))
    }

    fun setUdpSummary(ip: Ipv4Address, probed: Int, noResponse: Int): Boolean = update(ip) { host ->
        val previous = host.portSummary ?: PortSummary()
        host.copy(portSummary = previous.copy(udpProbed = probed, udpNoResponse = noResponse))
    }

    private fun update(ip: Ipv4Address, change: (Host) -> Host): Boolean {
        val current = hosts[ip] ?: return false
        val next = change(current)
        if (next == current) return false
        hosts[ip] = next.copy(deviceType = DeviceTypeClassifier.classify(next), os = OsClassifier.classify(next))
        return true
    }

    /** Aplica una pista; devuelve `true` si cambió algo. */
    fun apply(hit: DiscoveryHit): Boolean {
        if (hit.ip !in scope) return false
        val current = hosts[hit.ip] ?: Host(ip = hit.ip, isSelf = hit.ip == self, isGateway = hit.ip == gateway)
        val merged = merge(current, hit)
        val next = merged.copy(deviceType = DeviceTypeClassifier.classify(merged), os = OsClassifier.classify(merged))
        if (next == hosts[hit.ip]) return false
        hosts[hit.ip] = next
        return true
    }

    private fun merge(host: Host, hit: DiscoveryHit): Host = when (hit) {
        is DiscoveryHit.Alive -> host.copy(
            methods = host.methods + hit.method,
            rttMs = listOfNotNull(host.rttMs, hit.rttMs).minOrNull(),
        )
        is DiscoveryHit.Name -> {
            val name = hit.name.copy(name = hit.name.name.trimEnd('.'))
            if (host.names.size >= MAX_NAMES || host.names.any { it.name.equals(name.name, ignoreCase = true) && it.source == name.source }) {
                host
            } else {
                host.copy(names = host.names + name)
            }
        }
        is DiscoveryHit.Services -> host.copy(
            services = mergeServices(host.services, hit.services),
            txt = host.txt + hit.txt.filterKeys { it !in host.txt },
        )
        is DiscoveryHit.Upnp -> host.copy(upnp = mergeUpnp(host.upnp, hit.info))
        is DiscoveryHit.Netbios -> host.copy(netbiosGroup = host.netbiosGroup ?: hit.group)
        is DiscoveryHit.Mac -> host.copy(mac = host.mac ?: hit.mac)
    }

    private fun mergeServices(existing: List<AnnouncedService>, incoming: List<AnnouncedService>): List<AnnouncedService> {
        val result = existing.toMutableList()
        for (service in incoming) {
            val index = result.indexOfFirst { it.type == service.type && it.instance == service.instance }
            when {
                index < 0 -> if (result.size < MAX_SERVICES) result += service
                result[index].port == null && service.port != null -> result[index] = service
            }
        }
        return result
    }

    /** El XML del dispositivo raíz llega a veces de varias URL; se conserva lo primero y se rellenan huecos. */
    private fun mergeUpnp(a: UpnpInfo?, b: UpnpInfo): UpnpInfo = if (a == null) {
        b
    } else {
        UpnpInfo(
            friendlyName = a.friendlyName ?: b.friendlyName,
            manufacturer = a.manufacturer ?: b.manufacturer,
            modelName = a.modelName ?: b.modelName,
            modelNumber = a.modelNumber ?: b.modelNumber,
            deviceType = a.deviceType ?: b.deviceType,
            udn = a.udn ?: b.udn,
            server = a.server ?: b.server,
        )
    }

    private companion object {
        const val MAX_NAMES = 8
        const val MAX_SERVICES = 32
    }
}
