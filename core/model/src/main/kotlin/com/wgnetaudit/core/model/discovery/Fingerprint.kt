// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.discovery

import kotlinx.serialization.Serializable

enum class Confidence { LOW, MEDIUM, HIGH }

/** Certificado X.509 presentado por un servicio TLS (FR-FP-02). */
@Serializable
data class CertificateInfo(
    val subject: String,
    val issuer: String,
    val notBeforeMillis: Long,
    val notAfterMillis: Long,
    val selfSigned: Boolean,
    val keyAlgorithm: String,
    val keyBits: Int?,
    val signatureAlgorithm: String,
    val subjectAltNames: List<String> = emptyList(),
) {
    fun isExpired(nowMillis: Long): Boolean = nowMillis > notAfterMillis
}

/** Resultado del análisis TLS de un puerto (FR-FP-02). */
@Serializable
data class TlsInfo(
    /** Versión más alta negociada, p. ej. "TLS 1.3". */
    val negotiatedVersion: String?,
    val supportsTls13: Boolean,
    /** Versiones obsoletas que el servidor aún acepta ("TLS 1.0", "TLS 1.1"). */
    val legacyVersionsAccepted: List<String>,
    val certificate: CertificateInfo?,
)

/**
 * Identificación de un servicio (SPEC-001 FR-FP-03): producto, versión y CPE para buscar
 * vulnerabilidades en M4, con su confianza y la evidencia recortada.
 */
@Serializable
data class ServiceFingerprint(
    val service: String?,
    val product: String? = null,
    val version: String? = null,
    val extraInfo: String? = null,
    val os: String? = null,
    val deviceType: DeviceType? = null,
    val cpe: List<String> = emptyList(),
    val confidence: Confidence = Confidence.LOW,
    val tls: TlsInfo? = null,
    /** Banner o respuesta recortada (máx. 2 KB), solo para el modo experto. */
    val evidence: String? = null,
) {
    val productVersion: String? get() = listOfNotNull(product, version).joinToString(" ").ifBlank { null }
}
