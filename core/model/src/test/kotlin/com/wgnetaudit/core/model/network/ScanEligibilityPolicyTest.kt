// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.network

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.network.ScanEligibility.BlockReason
import com.wgnetaudit.core.model.network.ScanEligibility.Warning
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class ScanEligibilityPolicyTest {

    private fun wifi(ip: String?, prefix: Int = 24, metered: Boolean = false) = NetworkState.Wifi(
        link = LinkInfo(
            interfaceName = "wlan0",
            ipv4 = ip?.let(Ipv4Address::parse),
            subnet = ip?.let { Ipv4Cidr.of(Ipv4Address.parse(it), prefix) },
            gateway = null,
            dnsServers = emptyList(),
            ipv6Addresses = emptyList(),
            metered = metered,
        ),
        wifi = null,
        wifiDetailsAvailability = WifiDetailsAvailability.MISSING_LOCATION_PERMISSION,
    )

    @Test
    fun `wifi domestica en 192-168-1-0-24 es escaneable sin avisos`() {
        assertEquals(
            ScanEligibility.Allowed(Ipv4Cidr.parse("192.168.1.0/24")),
            ScanEligibilityPolicy.evaluate(wifi("192.168.1.34")),
        )
    }

    @Test
    fun `sin conexion se bloquea`() {
        assertEquals(
            ScanEligibility.Blocked(BlockReason.NO_CONNECTION),
            ScanEligibilityPolicy.evaluate(NetworkState.Disconnected),
        )
    }

    @Test
    fun `datos moviles y ethernet se bloquean como no wifi`() {
        listOf(Transport.CELLULAR, Transport.ETHERNET, Transport.OTHER).forEach {
            assertEquals(
                ScanEligibility.Blocked(BlockReason.NOT_WIFI),
                ScanEligibilityPolicy.evaluate(NetworkState.NonWifi(it)),
            )
        }
    }

    @Test
    fun `vpn activa se bloquea con su propio motivo`() {
        assertEquals(
            ScanEligibility.Blocked(BlockReason.VPN_ACTIVE),
            ScanEligibilityPolicy.evaluate(NetworkState.NonWifi(Transport.VPN)),
        )
    }

    @Test
    fun `wifi sin ipv4 se bloquea`() {
        assertEquals(ScanEligibility.Blocked(BlockReason.NO_IPV4), ScanEligibilityPolicy.evaluate(wifi(null)))
    }

    @Test
    fun `subred publica se bloquea (ETH-01)`() {
        assertEquals(
            ScanEligibility.Blocked(BlockReason.NOT_PRIVATE_RANGE),
            ScanEligibilityPolicy.evaluate(wifi("81.40.10.5")),
        )
    }

    @Test
    fun `subred mayor que 22 avisa pero permite`() {
        val result = ScanEligibilityPolicy.evaluate(wifi("10.0.5.9", prefix = 16))
        assertEquals(ScanEligibility.Allowed(Ipv4Cidr.parse("10.0.0.0/16"), listOf(Warning.SUBNET_TOO_LARGE)), result)
    }

    @Test
    fun `una 22 justo no avisa`() {
        val result = ScanEligibilityPolicy.evaluate(wifi("10.0.5.9", prefix = 22))
        assertEquals(ScanEligibility.Allowed(Ipv4Cidr.parse("10.0.4.0/22")), result)
    }

    @Test
    fun `red de pago por uso avisa`() {
        val result = ScanEligibilityPolicy.evaluate(wifi("192.168.43.10", metered = true))
        assertEquals(ScanEligibility.Allowed(Ipv4Cidr.parse("192.168.43.0/24"), listOf(Warning.METERED)), result)
    }
}
