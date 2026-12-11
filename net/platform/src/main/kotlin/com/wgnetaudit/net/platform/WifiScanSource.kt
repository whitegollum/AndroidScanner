// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.wgnetaudit.core.model.audit.AccessPoint
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import javax.inject.Inject

/**
 * Puntos de acceso del último escaneo Wi-Fi del sistema (FR-WIFI-01..03). No se fuerza un escaneo:
 * Android lo limita a 4 cada 2 minutos (PLT-07) y los resultados en caché suelen ser recientes.
 */
class WifiScanSource @Inject constructor(
    @ApplicationContext private val context: Context,
) {
    /** Nulo si el sistema no da resultados (falta permiso o Wi-Fi desactivada). */
    @SuppressLint("MissingPermission")
    suspend fun accessPoints(): List<AccessPoint>? = withContext(Dispatchers.IO) {
        val wifi = ContextCompat.getSystemService(context.applicationContext, WifiManager::class.java) ?: return@withContext null
        try {
            wifi.scanResults.orEmpty().map { r ->
                AccessPoint(
                    ssid = ssidOf(r),
                    bssid = r.BSSID.orEmpty().lowercase(),
                    capabilities = r.capabilities.orEmpty(),
                    frequencyMhz = r.frequency,
                    levelDbm = r.level,
                )
            }.takeIf { it.isNotEmpty() }
        } catch (_: SecurityException) {
            null
        }
    }

    @Suppress("DEPRECATION")
    private fun ssidOf(r: android.net.wifi.ScanResult): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            r.wifiSsid?.toString()?.removeSurrounding("\"")?.takeIf { it.isNotBlank() && it != "<unknown ssid>" }
        } else {
            r.SSID?.takeIf { it.isNotBlank() }
        }
}
