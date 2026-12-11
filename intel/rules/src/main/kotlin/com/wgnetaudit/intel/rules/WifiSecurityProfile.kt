// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.rules

import com.wgnetaudit.core.model.network.WifiSecurity

/** Seguridad de un punto de acceso deducida de la cadena `capabilities` de Android (FR-WIFI-01/02). */
data class WifiSecurityProfile(
    val security: WifiSecurity,
    val wps: Boolean,
    /** Admite TKIP (cifrado obsoleto), aunque sea junto a CCMP. */
    val tkip: Boolean,
) {
    companion object {
        /**
         * Ejemplos: `[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]`, `[RSN-SAE-CCMP][ESS]`,
         * `[RSN-PSK+SAE-CCMP][ESS]` (transición), `[WEP][ESS]`, `[ESS]` (abierta), `[RSN-OWE-CCMP][ESS]`.
         */
        fun parse(capabilities: String): WifiSecurityProfile {
            val caps = capabilities.uppercase()
            val tokens = Regex("\\[([^\\]]*)]").findAll(caps).map { it.groupValues[1] }.toList()
            val rsn = tokens.filter { it.startsWith("RSN-") || it.startsWith("WPA2-") || it.startsWith("WPA3-") }
            val wpa1 = tokens.any { it.startsWith("WPA-") }
            val enterprise = tokens.any { it.contains("EAP") }
            val sae = rsn.any { "SAE" in it }
            val psk = rsn.any { "PSK" in it } || wpa1
            val security = when {
                tokens.any { it.startsWith("WEP") } -> WifiSecurity.WEP
                rsn.any { "OWE" in it } -> WifiSecurity.OWE
                enterprise && rsn.any { "SUITE_B" in it || "EAP_SUITE_B" in it } -> WifiSecurity.WPA3_ENTERPRISE
                enterprise -> WifiSecurity.ENTERPRISE
                sae && psk -> WifiSecurity.WPA2_WPA3_TRANSITION
                sae -> WifiSecurity.WPA3_SAE
                rsn.isNotEmpty() && psk -> WifiSecurity.WPA2_PSK
                wpa1 -> WifiSecurity.WPA_PSK
                tokens.none { it.startsWith("RSN") || it.startsWith("WPA") } -> WifiSecurity.OPEN
                else -> WifiSecurity.UNKNOWN
            }
            return WifiSecurityProfile(
                security = security,
                wps = tokens.any { it == "WPS" },
                tkip = tokens.any { "TKIP" in it } || (wpa1 && rsn.isEmpty()),
            )
        }
    }
}
