// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.DeviceChecks
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.discovery.ServiceFingerprint

/**
 * Las comprobaciones IPP y DNS identifican producto y versión mejor que la fase de servicios: se copian a
 * la identificación del puerto para que la fase de vulnerabilidades los busque (FR-INT-18, FR-INT-19).
 * Nunca se pisa una identificación que ya tenga versión.
 */
internal object CheckFingerprints {
    private const val IPP_PORT = 631
    private const val DNS_PORT = 53

    fun apply(host: Host, checks: DeviceChecks): Host {
        var ports = host.ports
        val model = checks.ippModel
        val firmware = checks.ippFirmware
        if (model != null && firmware != null) {
            ports = upgrade(ports, IPP_PORT, Protocol.TCP, addIfMissing = false) {
                ServiceFingerprint(service = "ipp", product = model, version = firmware, confidence = Confidence.MEDIUM)
            }
        }
        val cpe = checks.dnsCpe
        if (cpe != null) {
            val version = cpe.split(':').getOrNull(5)
            val product = checks.dnsVersion?.substringBeforeLast(' ')
            val fp = { ServiceFingerprint(service = "domain", product = product, version = version, cpe = listOf(cpe), confidence = Confidence.HIGH) }
            val tcp = ports.any { it.port == DNS_PORT && it.protocol == Protocol.TCP && it.state == PortState.OPEN }
            ports = if (tcp) upgrade(ports, DNS_PORT, Protocol.TCP, addIfMissing = false, fp) else upgrade(ports, DNS_PORT, Protocol.UDP, addIfMissing = true, fp)
        }
        return if (ports === host.ports) host else host.copy(ports = ports)
    }

    private fun upgrade(
        ports: List<PortObservation>,
        number: Int,
        protocol: Protocol,
        addIfMissing: Boolean,
        fingerprint: () -> ServiceFingerprint,
    ): List<PortObservation> {
        val existing = ports.firstOrNull { it.port == number && it.protocol == protocol }
        return when {
            existing == null && addIfMissing ->
                (ports + PortObservation(number, protocol, PortState.OPEN, serviceHint = "domain", fingerprint = fingerprint()))
                    .sortedWith(compareBy({ it.protocol }, { it.port }))
            existing == null || existing.fingerprint?.version != null -> ports
            // El servicio ha respondido: si la sonda UDP lo dejó como OPEN|FILTERED, ya se sabe que está abierto.
            else -> ports.map {
                if (it === existing) {
                    it.copy(state = PortState.OPEN, fingerprint = fingerprint().copy(tls = it.fingerprint?.tls, evidence = it.fingerprint?.evidence))
                } else {
                    it
                }
            }
        }
    }
}
