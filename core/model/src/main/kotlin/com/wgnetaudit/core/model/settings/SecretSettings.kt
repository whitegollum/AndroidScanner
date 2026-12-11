// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.settings

import kotlinx.coroutines.flow.Flow

/** Ajustes sensibles guardados cifrados en el dispositivo (FR-VULN-04, NFR-06). */
interface SecretSettings {
    /** Clave personal de la API de NVD (sube el límite de 5 a 50 peticiones cada 30 s). */
    suspend fun nvdApiKey(): String?

    suspend fun setNvdApiKey(key: String?)

    val hasNvdApiKey: Flow<Boolean>
}
