// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.discovery

import kotlinx.serialization.Serializable

import com.wgnetaudit.core.model.vuln.VulnerabilityReport

enum class Protocol { TCP, UDP }

/** Estado de un puerto (SPEC-001 FR-PORT-01, FR-PORT-03). */
enum class PortState {
    /** TCP: `connect()` completa. UDP: el servicio respondió a su sonda. */
    OPEN,

    /** TCP: `ECONNREFUSED` (RST). */
    CLOSED,

    /** TCP: sin respuesta dentro del tiempo de espera. */
    FILTERED,

    /** UDP sin respuesta: sin root no se lee el ICMP port unreachable, así que no se distingue. */
    OPEN_FILTERED,

    /** `EHOSTUNREACH` / `ENETUNREACH`. */
    UNREACHABLE,
}

/** Resultado de un puerto. Solo se guardan los interesantes (abiertos); el resto va en [PortSummary]. */
@Serializable
data class PortObservation(
    val port: Int,
    val protocol: Protocol,
    val state: PortState,
    val latencyMs: Double? = null,
    /** Nombre de servicio habitual para ese puerto (catálogo IANA/propio), no identificado aún (M3). */
    val serviceHint: String? = null,
    /** Dato devuelto por la sonda, p. ej. `sysDescr` de SNMP o la cabecera `SERVER` de SSDP. */
    val detail: String? = null,
    /** Identificación del servicio (M3); nula si no se ha identificado. */
    val fingerprint: ServiceFingerprint? = null,
    /** Vulnerabilidades conocidas del servicio identificado (M4). */
    val vulnerabilities: VulnerabilityReport? = null,
) {
    val label: String get() = "$port/${protocol.name.lowercase()}"
}

/** Recuento de lo escaneado en un host. */
@Serializable
data class PortSummary(
    val tcpScanned: Int = 0,
    val tcpClosed: Int = 0,
    val tcpFiltered: Int = 0,
    val udpProbed: Int = 0,
    val udpNoResponse: Int = 0,
)
