// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.network

import kotlinx.serialization.Serializable

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr

/** Estado de la red por defecto del dispositivo (SPEC-001 FR-NET-01). */
sealed interface NetworkState {

    /** No hay ninguna red activa. */
    data object Disconnected : NetworkState

    /** La red por defecto no es Wi-Fi (o hay una VPN por encima). */
    data class NonWifi(val transport: Transport) : NetworkState

    data class Wifi(
        val link: LinkInfo,
        /** `null` si el sistema no da datos de la Wi-Fi (p. ej. sin permiso de ubicación). */
        val wifi: WifiDetails?,
        val wifiDetailsAvailability: WifiDetailsAvailability,
    ) : NetworkState
}

enum class Transport { CELLULAR, ETHERNET, VPN, BLUETOOTH, OTHER }

/** Datos de capa IP de la interfaz Wi-Fi. */
data class LinkInfo(
    val interfaceName: String?,
    val ipv4: Ipv4Address?,
    val subnet: Ipv4Cidr?,
    val gateway: Ipv4Address?,
    val dnsServers: List<String>,
    val ipv6Addresses: List<String>,
    /** El sistema marca la red como de pago por uso. */
    val metered: Boolean,
)

/** Datos de radio de la Wi-Fi conectada. Los campos son nulos cuando el sistema los oculta. */
@Serializable
data class WifiDetails(
    val ssid: String?,
    val bssid: String?,
    val frequencyMhz: Int?,
    val rssiDbm: Int?,
    val linkSpeedMbps: Int?,
    val standard: WifiStandard,
    val security: WifiSecurity,
) {
    val band: WifiBand get() = WifiBand.fromFrequency(frequencyMhz)
}

/** Por qué pueden faltar SSID/BSSID (PLT-05). */
enum class WifiDetailsAvailability {
    AVAILABLE,
    MISSING_LOCATION_PERMISSION,
    LOCATION_DISABLED,
    UNAVAILABLE,
}

enum class WifiBand {
    GHZ_2_4, GHZ_5, GHZ_6, GHZ_60, UNKNOWN;

    companion object {
        fun fromFrequency(mhz: Int?): WifiBand = when (mhz) {
            null -> UNKNOWN
            in 2400..2500 -> GHZ_2_4
            in 4900..5899 -> GHZ_5
            in 5925..7125 -> GHZ_6
            in 58000..71000 -> GHZ_60
            else -> UNKNOWN
        }
    }
}

enum class WifiStandard { LEGACY, WIFI_4, WIFI_5, WIFI_6, WIFI_7, WIGIG, UNKNOWN }

/** Tipo de seguridad de la Wi-Fi conectada. La valoración de cada uno se hará en M5 (FR-WIFI-01). */
enum class WifiSecurity {
    OPEN,
    OWE,
    WEP,
    WPA_PSK,
    WPA2_PSK,
    WPA3_SAE,
    WPA2_WPA3_TRANSITION,
    ENTERPRISE,
    WPA3_ENTERPRISE,
    OTHER,
    UNKNOWN,
}
