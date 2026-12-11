// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.settings

import kotlinx.coroutines.flow.Flow
import kotlinx.serialization.Serializable

/**
 * Preferencias de escaneo (SPEC-001 FR-UX-01 «Ajustes»). Los valores de puertos y velocidad se guardan
 * por nombre (`QUICK`, `NORMAL`…) para no acoplar el modelo a los módulos de escaneo.
 */
@Serializable
data class ScanSettings(
    val ports: String = "QUICK",
    val profile: String = "NORMAL",
    /** FR-PORT-06 / D-05: activada por defecto, desactivable. */
    val snmpPublic: Boolean = true,
    /** FR-INT-16: comprobaciones automáticas de configuración, activadas por defecto. */
    val deviceChecks: Boolean = true,
)

interface UserSettings {
    val scan: Flow<ScanSettings>

    suspend fun update(change: (ScanSettings) -> ScanSettings)

    /** «Borrar datos»: historial, inventario, riesgos aceptados y caché de vulnerabilidades. */
    suspend fun clearAllData()
}
