// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.audit

import kotlinx.serialization.Serializable

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.network.WifiDetails

/** Gravedad de un hallazgo (SPEC-001 §7.2). */
enum class FindingSeverity { CRITICAL, HIGH, MEDIUM, LOW, INFO }

/**
 * Hallazgo de seguridad generado por una regla (FR-RISK-01/02). Los textos (título, qué significa,
 * impacto, cómo solucionarlo) viven en recursos por [ruleId] (FR-UX-03); aquí van los datos variables.
 */
@Serializable
data class Finding(
    /** Identificador estable entre escaneos: regla + host + puerto. */
    val key: String,
    val ruleId: String,
    val severity: FindingSeverity,
    val confidence: Confidence,
    val hostIp: Ipv4Address? = null,
    val port: Int? = null,
    val protocol: Protocol? = null,
    /** Valores para los textos de la regla (producto, versiones, número de CVE…). */
    val args: List<String> = emptyList(),
    val evidence: String? = null,
    val cves: List<String> = emptyList(),
    val cwes: List<String> = emptyList(),
    val acceptedReason: String? = null,
) {
    val accepted: Boolean get() = acceptedReason != null
}

/** Resultado de la evaluación: hallazgos ordenados y nota de la red (FR-RISK-03). */
data class Assessment(
    val findings: List<Finding>,
    val score: Int,
    val grade: Grade,
) {
    val open: List<Finding> get() = findings.filter { !it.accepted }
    fun count(severity: FindingSeverity) = open.count { it.severity == severity }
}

enum class Grade { A, B, C, D, E, F }

/** Punto de acceso visto en el escaneo Wi-Fi del sistema (FR-WIFI-01..03). */
@Serializable
data class AccessPoint(
    val ssid: String?,
    val bssid: String,
    /** Cadena `capabilities` de Android, p. ej. `[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]`. */
    val capabilities: String,
    val frequencyMhz: Int,
    val levelDbm: Int,
)

/** Lo que se sabe de la Wi-Fi al empezar el escaneo (Fase 0, SPEC-001 §6.4). */
@Serializable
data class WifiObservation(
    val connected: WifiDetails?,
    val accessPoints: List<AccessPoint>,
    /** `false` si el sistema no dio resultados de escaneo Wi-Fi (sin permiso o limitado). */
    val scanAvailable: Boolean,
)

/** Riesgos que el usuario ha aceptado conscientemente (FR-RISK-04). */
interface AcceptedRisks {
    val accepted: kotlinx.coroutines.flow.Flow<Map<String, String>>

    suspend fun accept(findingKey: String, reason: String)

    suspend fun revoke(findingKey: String)
}
