// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform

import com.wgnetaudit.core.model.network.NetworkState
import kotlinx.coroutines.flow.Flow

/** Fuente del estado de la red por defecto del dispositivo (FR-NET-01, FR-NET-04). */
interface NetworkInfoSource {
    /**
     * Flujo frío: al recolectarlo registra un callback de red y emite cada cambio.
     * Recolectarlo de nuevo vuelve a evaluar los permisos (necesario tras conceder ubicación).
     */
    fun observe(): Flow<NetworkState>
}
