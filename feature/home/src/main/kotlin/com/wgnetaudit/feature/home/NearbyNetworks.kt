// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import com.wgnetaudit.core.model.audit.AccessPoint
import com.wgnetaudit.core.model.network.WifiBand
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.intel.rules.WifiSecurityProfile

/** Una red de la lista de redes cercanas: un SSID, o un BSSID si la red es oculta (FR-WIFI-07). */
data class NearbyNetwork(
    /** Nulo si la red es oculta. */
    val ssid: String?,
    val bssids: List<String>,
    val security: WifiSecurity,
    val wps: Boolean,
    /** Señal del punto de acceso más fuerte. */
    val levelDbm: Int,
    val bands: Set<WifiBand>,
    val connected: Boolean,
    val saved: Boolean,
) {
    val apCount: Int get() = bssids.size

    /** Sin cifrado, o con un cifrado roto (WEP): se resalta en el color de error. */
    val insecure: Boolean get() = security == WifiSecurity.OPEN || security == WifiSecurity.WEP

    val key: String get() = ssid ?: bssids.first()
}

/** Cómo se conecta a una red (FR-WIFI-07, D-50). */
enum class ConnectMethod {
    /** Ya es la red conectada. */
    NONE,
    /** Panel Wi-Fi del sistema: redes guardadas, WEP, empresariales, ocultas o Android 10. */
    SYSTEM_PANEL,
    /** Proponer al sistema una red sin contraseña (abierta u OWE). */
    SUGGEST_OPEN,
    /** Proponer al sistema una red con contraseña (WPA/WPA2/WPA3 personal). */
    SUGGEST_PASSWORD,
}

object NearbyNetworks {
    /** API 30: `Settings.ACTION_WIFI_ADD_NETWORKS`. */
    const val ADD_NETWORKS_API = 30

    /**
     * Agrupa los puntos de acceso por SSID. Orden: la red conectada, después las guardadas y el resto por
     * señal (de más fuerte a más débil).
     */
    fun group(accessPoints: List<AccessPoint>, connectedSsid: String?, connectedBssid: String?, saved: Set<String>): List<NearbyNetwork> {
        val groups = accessPoints.groupBy { it.ssid ?: "bssid:${it.bssid}" }
        return groups.values.map { aps ->
            val strongest = aps.maxBy { it.levelDbm }
            val profiles = aps.map { WifiSecurityProfile.parse(it.capabilities) }
            val ssid = strongest.ssid
            val connected = (ssid != null && ssid == connectedSsid) || aps.any { connectedBssid != null && it.bssid.equals(connectedBssid, ignoreCase = true) }
            NearbyNetwork(
                ssid = ssid,
                bssids = aps.sortedByDescending { it.levelDbm }.map { it.bssid },
                // Si los puntos de acceso no coinciden, se muestra la seguridad del más fuerte.
                security = WifiSecurityProfile.parse(strongest.capabilities).security,
                wps = profiles.any { it.wps },
                levelDbm = strongest.levelDbm,
                bands = aps.map { WifiBand.fromFrequency(it.frequencyMhz) }.filter { it != WifiBand.UNKNOWN }.toSortedSet(),
                connected = connected,
                saved = connected || (ssid != null && ssid in saved),
            )
        }.sortedWith(compareByDescending<NearbyNetwork> { it.connected }.thenByDescending { it.saved }.thenByDescending { it.levelDbm })
    }

    fun connectMethod(network: NearbyNetwork, sdkInt: Int): ConnectMethod = when {
        network.connected -> ConnectMethod.NONE
        network.saved || network.ssid == null || sdkInt < ADD_NETWORKS_API -> ConnectMethod.SYSTEM_PANEL
        network.security == WifiSecurity.OPEN || network.security == WifiSecurity.OWE -> ConnectMethod.SUGGEST_OPEN
        network.security in PASSWORD_TYPES -> ConnectMethod.SUGGEST_PASSWORD
        else -> ConnectMethod.SYSTEM_PANEL
    }

    /** Longitud válida de una contraseña WPA: 8 a 63 caracteres (o 64 hexadecimales). */
    fun isValidPassphrase(password: String, security: WifiSecurity): Boolean = when (security) {
        WifiSecurity.WPA3_SAE -> password.isNotEmpty() && password.length <= MAX_PASSPHRASE
        else -> password.length in MIN_PASSPHRASE..MAX_PASSPHRASE ||
            (password.length == HEX_PSK && password.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' })
    }

    private val PASSWORD_TYPES = setOf(WifiSecurity.WPA_PSK, WifiSecurity.WPA2_PSK, WifiSecurity.WPA3_SAE, WifiSecurity.WPA2_WPA3_TRANSITION)
    private const val MIN_PASSPHRASE = 8
    private const val MAX_PASSPHRASE = 63
    private const val HEX_PSK = 64
}
