// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.history

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.audit.WifiObservation
import com.wgnetaudit.core.model.discovery.CertificateInfo
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.DeviceChecks
import com.wgnetaudit.core.model.discovery.NfsExportObservation
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.UpnpMappingObservation
import com.wgnetaudit.core.model.discovery.HostName
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.discovery.ServiceFingerprint
import com.wgnetaudit.core.model.discovery.TlsInfo
import com.wgnetaudit.core.model.network.WifiDetails
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.model.network.WifiStandard
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AnonymizerTest {
    @Test
    fun `no quedan ips, nombres, ssid ni mac en el informe anonimizado`() {
        val ip = Ipv4Address.parse("192.168.1.6")
        val gw = Ipv4Address.parse("192.168.1.1")
        val nas = Host(
            ip, names = listOf(HostName("juan-nas.local", NameSource.MDNS)), mac = "00:11:22:33:44:55",
            ports = listOf(
                PortObservation(
                    443, Protocol.TCP, PortState.OPEN,
                    fingerprint = ServiceFingerprint(
                        "https", "nginx", "1.24", extraInfo = "título «juan-nas.local»", evidence = "Location: https://192.168.1.6/",
                        tls = TlsInfo("TLS 1.2", false, emptyList(), CertificateInfo("juan-nas.local", "juan-nas.local", 0, 1, true, "RSA", 2048, "SHA256", listOf("192.168.1.6"))),
                    ),
                ),
            ),
        )
        val snapshot = ScanSnapshot(
            networkKey = "wifi:CasaJuan|aa:bb", networkName = "CasaJuan", target = "192.168.1.0/24", gateway = gw,
            startedAtMillis = 1, finishedAtMillis = 2, hosts = listOf(Host(gw, isGateway = true), nas),
            findings = listOf(
                Finding("wifi_wps", "wifi_wps", FindingSeverity.MEDIUM, Confidence.HIGH, args = listOf("CasaJuan")),
                Finding("inv_new_device|mdns:juan-nas.local", "inv_new_device", FindingSeverity.INFO, Confidence.HIGH, hostIp = ip, args = listOf("juan-nas"), acceptedReason = "es mío"),
            ),
            wifi = WifiObservation(WifiDetails("CasaJuan", "aa:bb:cc:dd:ee:ff", 5180, -50, 866, WifiStandard.WIFI_5, WifiSecurity.WPA2_PSK), emptyList(), true),
            identities = mapOf("192.168.1.1" to "gateway", "192.168.1.6" to "mdns:juan-nas.local"),
        )
        val json = ReportDocument(generator = "test", generatedAtMillis = 0, anonymized = true, scan = Anonymizer.apply(snapshot)).toJson()
        listOf("192.168.1", "juan", "CasaJuan", "00:11:22", "aa:bb:cc").forEach {
            assertFalse(json.contains(it, ignoreCase = true), "El informe contiene «$it»")
        }
        assertTrue(json.contains("198.18.0.1"))
        assertTrue(json.contains("\"schemaVersion\": \"1.0.0\""))
        val anon = Anonymizer.apply(snapshot)
        assertEquals("inv_new_device|device-2", anon.findings[1].key)
    }

    @Test
    fun `las comprobaciones no filtran wifi, usuarios ni ips`() {
        val gw = Ipv4Address.parse("192.168.1.1")
        val tv = Ipv4Address.parse("192.168.1.11")
        val snapshot = ScanSnapshot(
            networkKey = "k", networkName = null, target = "192.168.1.0/24", gateway = gw, startedAtMillis = 0, finishedAtMillis = 1,
            hosts = listOf(
                Host(gw, checks = DeviceChecks(upnpMappings = listOf(UpnpMappingObservation("TCP", 3389, "192.168.1.11", 3389, "PC de Ana", sensitive = true)))),
                Host(tv, checks = DeviceChecks(castName = "Tele de Ana", castSsid = "CasaGarcia", netbiosUsers = listOf("ANA"))),
            ),
            findings = listOf(
                Finding("cast_info|192.168.1.11", "cast_info", FindingSeverity.INFO, Confidence.HIGH, tv, args = listOf("Tele de Ana", "CasaGarcia")),
                Finding("netbios_users|192.168.1.11", "netbios_users", FindingSeverity.LOW, Confidence.MEDIUM, tv, args = listOf("ANA")),
            ),
        )
        val json = ReportDocument(generator = "WGnetAudit", generatedAtMillis = 0, anonymized = true, scan = Anonymizer.apply(snapshot)).toJson()
        listOf("CasaGarcia", "Tele de Ana", "\"ANA\"", "192.168.1.").forEach { assertFalse(it in json, "Queda «$it» en el informe") }
    }

    @Test
    fun `rutas nfs y nombre de impresora no salen en el informe`() {
        val nas = Ipv4Address.parse("192.168.1.6")
        val snapshot = ScanSnapshot(
            networkKey = "k", networkName = null, target = "192.168.1.0/24", gateway = null, startedAtMillis = 0, finishedAtMillis = 1,
            hosts = listOf(
                Host(
                    nas,
                    checks = DeviceChecks(
                        ippName = "Impresora de Marta",
                        nfsExports = listOf(NfsExportObservation("/home/marta", emptyList()), NfsExportObservation("/srv/fotos", listOf("portatil-luis"))),
                    ),
                ),
            ),
            findings = listOf(Finding("nfs_export_world|192.168.1.6", "nfs_export_world", FindingSeverity.HIGH, Confidence.HIGH, nas, args = listOf("/home/marta"))),
        )
        val json = ReportDocument(generator = "WGnetAudit", generatedAtMillis = 0, anonymized = true, scan = Anonymizer.apply(snapshot)).toJson()
        listOf("marta", "Marta", "portatil-luis", "/srv/fotos").forEach { assertFalse(it in json, "Queda «$it» en el informe") }
    }
}
