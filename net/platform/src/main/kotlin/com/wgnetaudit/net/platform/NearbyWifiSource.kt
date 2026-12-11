// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WifiManager
import androidx.core.content.ContextCompat
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeoutOrNull
import javax.inject.Inject
import javax.inject.Singleton

/** Resultado de pedir un escaneo Wi-Fi nuevo (FR-WIFI-07). */
enum class WifiRefreshResult {
    /** El sistema hizo un escaneo nuevo. */
    UPDATED,
    /** El sistema lo rechazó o no dio resultados nuevos (límite de PLT-07): se usan los de la caché. */
    THROTTLED,
}

/**
 * Escaneo Wi-Fi a petición del usuario y redes guardadas conocidas (FR-WIFI-07). Desde Android 10 las
 * apps normales no pueden leer las redes guardadas, así que se combinan las que devuelva el sistema con las
 * que el usuario guarde desde la app mientras está abierta.
 */
@Singleton
class NearbyWifiSource @Inject constructor(
    @ApplicationContext private val context: Context,
) {
    private val savedThisSession = MutableStateFlow<Set<String>>(emptySet())
    val savedInApp: StateFlow<Set<String>> = savedThisSession.asStateFlow()

    private val wifi: WifiManager?
        get() = ContextCompat.getSystemService(context.applicationContext, WifiManager::class.java)

    /** Pide un escaneo y espera sus resultados como mucho [timeoutMillis]. Nunca reintenta (PLT-07). */
    @Suppress("DEPRECATION")
    suspend fun refresh(timeoutMillis: Long = 12_000): WifiRefreshResult {
        val manager = wifi ?: return WifiRefreshResult.THROTTLED
        val done = CompletableDeferred<Boolean>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                done.complete(intent?.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false) == true)
            }
        }
        ContextCompat.registerReceiver(
            context,
            receiver,
            IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        return try {
            val started = try {
                manager.startScan()
            } catch (_: SecurityException) {
                false
            }
            if (!started) return WifiRefreshResult.THROTTLED
            if (withTimeoutOrNull(timeoutMillis) { done.await() } == true) WifiRefreshResult.UPDATED else WifiRefreshResult.THROTTLED
        } finally {
            runCatching { context.unregisterReceiver(receiver) }
        }
    }

    /** SSID de las redes guardadas que el sistema deje ver (normalmente ninguna desde Android 10). */
    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun savedSsids(): Set<String> {
        val system = try {
            wifi?.configuredNetworks.orEmpty().mapNotNull { it.SSID?.removeSurrounding("\"")?.takeIf(String::isNotBlank) }
        } catch (_: SecurityException) {
            emptyList()
        }
        return system.toSet() + savedThisSession.value
    }

    /** El usuario guardó [ssid] en el sistema desde la app (`ACTION_WIFI_ADD_NETWORKS`). */
    fun markSaved(ssid: String) = savedThisSession.update { it + ssid }
}
