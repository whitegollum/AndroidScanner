// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform

import android.net.LinkProperties
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.os.Build
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.network.LinkInfo
import com.wgnetaudit.core.model.network.WifiDetails
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.model.network.WifiStandard
import java.net.Inet4Address
import java.net.Inet6Address

internal object LinkInfoMapper {
    fun map(props: LinkProperties?, metered: Boolean): LinkInfo {
        val v4 = props?.linkAddresses?.firstOrNull { it.address is Inet4Address }
        val ipv4 = v4?.address?.address?.let(Ipv4Address::fromBytes)
        val gateway = props?.routes
            ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.address?.let(Ipv4Address::fromBytes)
            ?.takeIf { it.bits != 0 }
        return LinkInfo(
            interfaceName = props?.interfaceName,
            ipv4 = ipv4,
            subnet = if (ipv4 != null) Ipv4Cidr.of(ipv4, v4.prefixLength) else null,
            gateway = gateway,
            dnsServers = props?.dnsServers.orEmpty().mapNotNull { it.hostAddress },
            ipv6Addresses = props?.linkAddresses.orEmpty()
                .filter { it.address is Inet6Address }
                .mapNotNull { it.address.hostAddress?.substringBefore('%')?.let { a -> "$a/${it.prefixLength}" } },
            metered = metered,
        )
    }
}

internal object WifiInfoMapper {
    private const val UNKNOWN_SSID = "<unknown ssid>"
    private const val REDACTED_BSSID = "02:00:00:00:00:00"
    private const val INVALID_RSSI = -127

    fun map(info: WifiInfo): WifiDetails = WifiDetails(
        ssid = cleanSsid(info.ssid),
        bssid = info.bssid?.takeUnless { it == REDACTED_BSSID },
        frequencyMhz = info.frequency.takeIf { it > 0 },
        rssiDbm = info.rssi.takeIf { it > INVALID_RSSI && it < 0 },
        linkSpeedMbps = info.linkSpeed.takeIf { it > 0 },
        standard = standard(info),
        security = security(info),
    )

    /** El sistema devuelve el SSID entre comillas, o `<unknown ssid>` cuando lo oculta. */
    internal fun cleanSsid(raw: String?): String? {
        if (raw.isNullOrBlank() || raw == UNKNOWN_SSID) return null
        return if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) raw.substring(1, raw.length - 1) else raw
    }

    private fun standard(info: WifiInfo): WifiStandard {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return WifiStandard.UNKNOWN
        return when (info.wifiStandard) {
            ScanResult.WIFI_STANDARD_LEGACY -> WifiStandard.LEGACY
            ScanResult.WIFI_STANDARD_11N -> WifiStandard.WIFI_4
            ScanResult.WIFI_STANDARD_11AC -> WifiStandard.WIFI_5
            ScanResult.WIFI_STANDARD_11AX -> WifiStandard.WIFI_6
            ScanResult.WIFI_STANDARD_11AD -> WifiStandard.WIGIG
            ScanResult.WIFI_STANDARD_11BE -> WifiStandard.WIFI_7
            else -> WifiStandard.UNKNOWN
        }
    }


    /**
     * `currentSecurityType` existe desde API 31. En API 29–30 la seguridad se obtendrá del escaneo
     * Wi-Fi (`ScanResult.capabilities`) en M5 (FR-WIFI-01).
     */
    private fun security(info: WifiInfo): WifiSecurity {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return WifiSecurity.UNKNOWN
        return when (info.currentSecurityType) {
            WifiInfo.SECURITY_TYPE_OPEN -> WifiSecurity.OPEN
            WifiInfo.SECURITY_TYPE_OWE -> WifiSecurity.OWE
            WifiInfo.SECURITY_TYPE_WEP -> WifiSecurity.WEP
            WifiInfo.SECURITY_TYPE_PSK -> WifiSecurity.WPA2_PSK
            WifiInfo.SECURITY_TYPE_SAE -> WifiSecurity.WPA3_SAE
            WifiInfo.SECURITY_TYPE_EAP -> WifiSecurity.ENTERPRISE
            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT,
            -> WifiSecurity.WPA3_ENTERPRISE
            WifiInfo.SECURITY_TYPE_UNKNOWN -> WifiSecurity.UNKNOWN
            else -> WifiSecurity.OTHER
        }
    }
}
