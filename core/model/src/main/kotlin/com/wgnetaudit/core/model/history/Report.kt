// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.history

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.WifiObservation
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Informe exportable (SPEC-001 §7.6, FR-REP-02). Esquema: docs/wgnetaudit-report.schema.json. */
@Serializable
data class ReportDocument(
    val schemaVersion: String = SCHEMA_VERSION,
    val generator: String,
    val generatedAtMillis: Long,
    val anonymized: Boolean,
    val scan: ScanSnapshot,
) {
    fun toJson(): String = JSON.encodeToString(serializer(), this)

    companion object {
        const val SCHEMA_VERSION = "1.0.0"
        private val JSON = Json { prettyPrint = true; encodeDefaults = true }
    }
}

/**
 * Anonimización del informe (FR-REP-02): sustituye IPs por direcciones de documentación
 * (198.18.0.0/15, RFC 2544), y elimina MAC, SSID/BSSID, nombres de dispositivo, evidencias y
 * datos de certificados, que pueden identificar la red o a sus usuarios.
 */
object Anonymizer {
    private const val REDACTED = "[anonimizado]"

    fun apply(s: ScanSnapshot): ScanSnapshot {
        val ips = (s.hosts.map { it.ip } + listOfNotNull(s.gateway)).distinct().sortedBy { it.unsigned }
        val ipMap = ips.mapIndexed { i, ip -> ip to Ipv4Address.parse("198.18.${(i + 1) / 256}.${(i + 1) % 256}") }.toMap()
        val idMap = s.identities.values.distinct().mapIndexed { i, id ->
            id to if (id == "self" || id == "gateway") id else "device-${i + 1}"
        }.toMap()
        val ssid = s.networkName ?: s.wifi?.connected?.ssid
        val replacements = buildList {
            ipMap.forEach { (real, fake) -> add(real.toString() to fake.toString()) }
            idMap.forEach { (real, fake) -> add(real to fake) }
            ssid?.takeIf { it.isNotBlank() }?.let { add(it to "Wi-Fi") }
            s.hosts.mapNotNull { it.checks?.castSsid }.filter { it.isNotBlank() }.distinct().forEach { add(it to "Wi-Fi") }
            s.hosts.flatMap { it.checks?.netbiosUsers.orEmpty() + listOfNotNull(it.checks?.castName) }.filter { it.isNotBlank() }.distinct()
                .forEachIndexed { i, name -> add(name to "user-${i + 1}") }
            // Rutas NFS (pueden llevar nombres de usuario), sus clientes y el nombre de la impresora (FR-INT-18, FR-INT-20).
            s.hosts.flatMap { h -> h.checks?.nfsExports.orEmpty().flatMap { listOf(it.path) + it.clients } }.filter { it.length > 1 }.distinct()
                .forEachIndexed { i, text -> add(text to "nfs-${i + 1}") }
            s.hosts.mapNotNull { it.checks?.ippName }.filter { it.isNotBlank() }.distinct()
                .forEachIndexed { i, name -> add(name to "printer-${i + 1}") }
            s.hosts.flatMap { h -> h.names.map { it.name } + listOfNotNull(h.displayName) }.distinct()
                .forEachIndexed { i, name -> add(name to "device-name-${i + 1}") }
        }.sortedByDescending { it.first.length }

        fun scrub(text: String?): String? = text?.let { t -> replacements.fold(t) { acc, (a, b) -> acc.replace(a, b) } }

        return s.copy(
            networkKey = "anonymized",
            networkName = null,
            target = REDACTED,
            gateway = s.gateway?.let { ipMap[it] },
            hosts = s.hosts.map { h ->
                h.copy(
                    ip = ipMap.getValue(h.ip),
                    names = emptyList(),
                    mac = null,
                    services = h.services.map { it.copy(instance = null) },
                    txt = h.txt.filterKeys { it in setOf("md", "model", "ty", "manufacturer", "usb_MFG", "usb_MDL") },
                    upnp = h.upnp?.copy(friendlyName = null, udn = null),
                    netbiosGroup = null,
                    checks = h.checks?.let { c ->
                        c.copy(
                            netbiosUsers = c.netbiosUsers?.map { REDACTED },
                            castName = null,
                            castSsid = null,
                            ippName = null,
                            nfsExports = c.nfsExports?.map { e -> e.copy(path = REDACTED, clients = if (e.world) emptyList() else listOf(REDACTED)) },
                            upnpMappings = c.upnpMappings?.map { m -> m.copy(internalClient = scrub(m.internalClient)!!, description = scrub(m.description)) },
                        )
                    },
                    ports = h.ports.map { p ->
                        p.copy(
                            detail = scrub(p.detail),
                            fingerprint = p.fingerprint?.let { fp ->
                                fp.copy(
                                    extraInfo = scrub(fp.extraInfo),
                                    evidence = null,
                                    tls = fp.tls?.let { tls ->
                                        tls.copy(certificate = tls.certificate?.copy(subject = REDACTED, issuer = REDACTED, subjectAltNames = emptyList()))
                                    },
                                )
                            },
                        )
                    },
                )
            },
            findings = s.findings.map { f ->
                f.copy(
                    key = scrub(f.key)!!,
                    hostIp = f.hostIp?.let { ipMap[it] },
                    args = f.args.map { scrub(it)!! },
                    evidence = null,
                    acceptedReason = f.acceptedReason?.let { REDACTED },
                )
            },
            wifi = s.wifi?.let { WifiObservation(it.connected?.copy(ssid = null, bssid = null), emptyList(), it.scanAvailable) },
            identities = s.identities.map { (ip, id) -> (ipMap[Ipv4Address.parse(ip)]?.toString() ?: REDACTED) to idMap.getValue(id) }.toMap(),
        )
    }
}
