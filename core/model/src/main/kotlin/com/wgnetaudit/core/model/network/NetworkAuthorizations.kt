// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.network

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr

/** Identidad de una red para recordar la autorización: SSID + BSSID del punto de acceso (ETH-02). */
data class NetworkKey(val ssid: String, val bssid: String) {
    companion object {
        /** Solo se puede recordar si el sistema da SSID y BSSID (requiere permiso de ubicación). */
        fun from(wifi: WifiDetails?): NetworkKey? {
            val ssid = wifi?.ssid ?: return null
            val bssid = wifi.bssid ?: return null
            return NetworkKey(ssid, bssid.lowercase())
        }
    }
}

/** Registro de las redes que el usuario ha confirmado que son suyas o que tiene permiso para auditar. */
interface NetworkAuthorizations {
    suspend fun isAuthorized(key: NetworkKey): Boolean

    suspend fun authorize(key: NetworkKey, subnet: Ipv4Cidr, gateway: Ipv4Address?)
}
