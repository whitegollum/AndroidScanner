// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.rules

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.discovery.DeviceChecks
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.NfsExportObservation
import com.wgnetaudit.core.model.discovery.UpnpMappingObservation
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Reglas sobre las comprobaciones automáticas de configuración (FR-INT-16). */
class CheckRulesTest {
    private val gw = Ipv4Address.parse("192.168.1.1")

    private fun evaluate(vararg hosts: Host) = RuleEngine.evaluate(AuditInput(hosts.toList(), gw, emptyList(), null))

    @Test
    fun `redirecciones upnp delicadas, permanentes y desactivadas`() {
        val router = Host(
            gw,
            isGateway = true,
            checks = DeviceChecks(
                upnpMappings = listOf(
                    UpnpMappingObservation("TCP", 3389, "192.168.1.30", 3389, "RDP", permanent = true, sensitive = true),
                    UpnpMappingObservation("UDP", 554, "192.168.1.31", 554, "Cam", sensitive = true),
                    UpnpMappingObservation("TCP", 51413, "192.168.1.40", 51413, "Transmission", permanent = true),
                    UpnpMappingObservation("TCP", 22, "192.168.1.41", 22, "viejo", sensitive = true, enabled = false),
                ),
            ),
        )
        val findings = evaluate(router)
        val exposed = findings.filter { it.ruleId == RuleIds.UPNP_PORT_EXPOSED }
        assertEquals(listOf(3389, 554), exposed.mapNotNull { it.port }.sortedDescending())
        assertTrue(exposed.all { it.severity == FindingSeverity.HIGH })
        assertEquals(2, exposed.map { it.key }.distinct().size)
        val others = findings.single { it.ruleId == RuleIds.UPNP_MAPPINGS }
        assertEquals(FindingSeverity.MEDIUM, others.severity)
        assertEquals("1", others.args[0])
    }

    @Test
    fun `shelly, esphome, onvif, netbios y cast`() {
        val ip = { n: Int -> Ipv4Address.parse("192.168.1.$n") }
        val findings = evaluate(
            Host(ip(6), checks = DeviceChecks(shellyAuthDisabled = true, shellyModel = "Plus1")),
            Host(ip(7), checks = DeviceChecks(esphomeEncrypted = false, esphomeVersion = "2024.6.1")),
            Host(ip(8), checks = DeviceChecks(esphomeEncrypted = true)),
            Host(ip(9), checks = DeviceChecks(onvifOpenInfo = true, onvifModel = "ACME Cam-1")),
            Host(ip(10), checks = DeviceChecks(netbiosUsers = listOf("ANA"))),
            Host(ip(11), checks = DeviceChecks(castName = "Salón", castSsid = "MiWifi")),
            Host(ip(12), checks = DeviceChecks(shellyAuthDisabled = false, onvifOpenInfo = false, netbiosUsers = emptyList())),
        )
        val byRule = findings.associateBy { it.ruleId }
        assertEquals(FindingSeverity.HIGH, byRule.getValue(RuleIds.IOT_SHELLY_NOAUTH).severity)
        assertEquals(listOf("Plus1"), byRule.getValue(RuleIds.IOT_SHELLY_NOAUTH).args)
        assertEquals(FindingSeverity.MEDIUM, byRule.getValue(RuleIds.IOT_ESPHOME_PLAIN).severity)
        assertEquals(FindingSeverity.MEDIUM, byRule.getValue(RuleIds.CAM_ONVIF_OPEN).severity)
        assertEquals(listOf("ANA"), byRule.getValue(RuleIds.NETBIOS_USERS).args)
        assertEquals(listOf("Salón", "MiWifi"), byRule.getValue(RuleIds.CAST_INFO).args)
        assertEquals(1, findings.count { it.ruleId == RuleIds.IOT_ESPHOME_PLAIN })
        assertTrue(findings.none { it.hostIp == ip(12) })
    }

    @Test
    fun `aislamiento de clientes solo con el escaneo completo y por wifi`() {
        val wifi = com.wgnetaudit.core.model.audit.WifiObservation(
            com.wgnetaudit.core.model.network.WifiDetails("Invitados", "aa:bb:cc:dd:ee:ff", 2437, -50, 72, com.wgnetaudit.core.model.network.WifiStandard.WIFI_4, com.wgnetaudit.core.model.network.WifiSecurity.WPA2_PSK),
            emptyList(),
            true,
        )
        val me = Host(Ipv4Address.parse("192.168.1.50"), isSelf = true)
        val router = Host(gw, isGateway = true)
        fun run(complete: Boolean, w: com.wgnetaudit.core.model.audit.WifiObservation?, vararg hosts: Host) =
            RuleEngine.evaluate(AuditInput(hosts.toList(), gw, emptyList(), w, discoveryComplete = complete)).filter { it.ruleId == RuleIds.WIFI_ISOLATION }
        val note = run(true, wifi, me, router).single()
        assertEquals(FindingSeverity.INFO, note.severity)
        assertEquals(com.wgnetaudit.core.model.discovery.Confidence.LOW, note.confidence)
        assertTrue(run(false, wifi, me, router).isEmpty())
        assertTrue(run(true, null, me, router).isEmpty())
        assertTrue(run(true, wifi, me, router, Host(Ipv4Address.parse("192.168.1.7"))).isEmpty())
    }

    @Test
    fun `impresora sin tls, dns sin protecciones y nfs`() {
        val ip = { n: Int -> Ipv4Address.parse("192.168.1.$n") }
        val findings = evaluate(
            Host(gw, isGateway = true, checks = DeviceChecks(dnsVersion = "dnsmasq 2.80", dnsDnssecValidates = false, dnsRebindProtected = false)),
            Host(ip(20), checks = DeviceChecks(ippModel = "HP M404", ippSecure = false)),
            Host(ip(21), checks = DeviceChecks(ippModel = "Brother", ippSecure = true)),
            Host(
                ip(30),
                checks = DeviceChecks(
                    nfsExports = listOf(
                        NfsExportObservation("/fotos", emptyList()),
                        NfsExportObservation("/pub", listOf("*")),
                        NfsExportObservation("/backup", listOf("192.168.1.5")),
                    ),
                ),
            ),
            Host(ip(31), checks = DeviceChecks(dnsDnssecValidates = true, dnsRebindProtected = true, nfsExports = emptyList())),
        )
        val byRule = findings.groupBy { it.ruleId }
        assertEquals(FindingSeverity.MEDIUM, byRule.getValue(RuleIds.DNS_NO_REBIND).single().severity)
        assertEquals(listOf("dnsmasq 2.80"), byRule.getValue(RuleIds.DNS_NO_DNSSEC).single().args)
        assertEquals(listOf("HP M404"), byRule.getValue(RuleIds.PRN_IPP_PLAIN).single().args)
        val world = byRule.getValue(RuleIds.NFS_EXPORT_WORLD).single()
        assertEquals(FindingSeverity.HIGH, world.severity)
        assertEquals(listOf("/fotos, /pub"), world.args)
        assertEquals("/fotos → *\n/pub → *", world.evidence)
        assertEquals(listOf("1", "/backup"), byRule.getValue(RuleIds.NFS_EXPORTS).single().args)
        assertTrue(findings.none { it.hostIp == ip(21) || it.hostIp == ip(31) })
    }
}
