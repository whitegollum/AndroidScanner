// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.rules

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.AccessPoint
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.audit.Grade
import com.wgnetaudit.core.model.audit.WifiObservation
import com.wgnetaudit.core.model.discovery.CertificateInfo
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.discovery.ServiceFingerprint
import com.wgnetaudit.core.model.discovery.TlsInfo
import com.wgnetaudit.core.model.discovery.UpnpInfo
import com.wgnetaudit.core.model.network.WifiDetails
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.model.network.WifiStandard
import com.wgnetaudit.core.model.vuln.Cve
import com.wgnetaudit.core.model.vuln.Cvss
import com.wgnetaudit.core.model.vuln.CvssSeverity
import com.wgnetaudit.core.model.vuln.KevInfo
import com.wgnetaudit.core.model.vuln.MatchConfidence
import com.wgnetaudit.core.model.vuln.VulnerabilityMatch
import com.wgnetaudit.core.model.vuln.VulnerabilityReport
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class WifiSecurityProfileTest {
    @Test
    fun `capabilities de android`() {
        assertEquals(WifiSecurityProfile(WifiSecurity.WPA2_PSK, wps = true, tkip = false), WifiSecurityProfile.parse("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]"))
        assertEquals(WifiSecurity.WPA3_SAE, WifiSecurityProfile.parse("[RSN-SAE-CCMP][ESS][MFPR]").security)
        assertEquals(WifiSecurity.WPA2_WPA3_TRANSITION, WifiSecurityProfile.parse("[RSN-PSK+SAE-CCMP][ESS]").security)
        assertEquals(WifiSecurity.WEP, WifiSecurityProfile.parse("[WEP][ESS]").security)
        assertEquals(WifiSecurity.OPEN, WifiSecurityProfile.parse("[ESS]").security)
        assertEquals(WifiSecurity.OWE, WifiSecurityProfile.parse("[RSN-OWE-CCMP][ESS]").security)
        val wpa1 = WifiSecurityProfile.parse("[WPA-PSK-TKIP][ESS]")
        assertEquals(WifiSecurity.WPA_PSK, wpa1.security)
        assertTrue(wpa1.tkip)
        assertTrue(WifiSecurityProfile.parse("[WPA2-PSK-CCMP+TKIP][ESS]").tkip)
        assertEquals(WifiSecurity.ENTERPRISE, WifiSecurityProfile.parse("[WPA2-EAP-CCMP][RSN-EAP-CCMP][ESS]").security)
    }
}

class RuleEngineTest {
    private val gw = Ipv4Address.parse("192.168.1.1")
    private val nas = Ipv4Address.parse("192.168.1.6")

    private fun tcp(port: Int, fp: ServiceFingerprint? = null, vulns: VulnerabilityReport? = null) =
        PortObservation(port, Protocol.TCP, PortState.OPEN, fingerprint = fp, vulnerabilities = vulns)

    private fun input(vararg hosts: Host, wifi: WifiObservation? = null, dns: List<String> = listOf("192.168.1.1")) =
        AuditInput(hosts.toList(), gw, dns.map(Ipv4Address::parse), wifi, nowMillis = 2_000_000_000_000L)

    private fun rules(findings: List<Finding>) = findings.map { it.ruleId }.toSet()

    private fun wifi(caps: String, vararg others: AccessPoint) = WifiObservation(
        WifiDetails("Casa", "aa:bb:cc:00:00:01", 5180, -50, 866, WifiStandard.WIFI_5, WifiSecurity.WPA2_PSK),
        listOf(AccessPoint("Casa", "aa:bb:cc:00:00:01", caps, 5180, -50)) + others,
        scanAvailable = true,
    )

    @Test
    fun `wifi con wps y gemela abierta`() {
        val twin = AccessPoint("Casa", "de:ad:be:ef:00:01", "[ESS]", 2437, -70)
        val findings = RuleEngine.evaluate(input(wifi = wifi("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]", twin)))
        assertEquals(setOf(RuleIds.WIFI_WPS, RuleIds.WIFI_TWIN), rules(findings))
    }

    @Test
    fun `wifi abierta, wep y wpa1`() {
        assertEquals(setOf(RuleIds.WIFI_OPEN), rules(RuleEngine.evaluate(input(wifi = wifi("[ESS]")))))
        assertEquals(setOf(RuleIds.WIFI_WEP), rules(RuleEngine.evaluate(input(wifi = wifi("[WEP][ESS]")))))
        assertEquals(setOf(RuleIds.WIFI_TKIP), rules(RuleEngine.evaluate(input(wifi = wifi("[WPA-PSK-TKIP][ESS]")))))
        assertTrue(RuleEngine.evaluate(input(wifi = wifi("[RSN-SAE-CCMP][ESS]"))).isEmpty())
    }

    @Test
    fun `router movistar del laboratorio`() {
        val cert = CertificateInfo("router", "router", 0, 1_900_000_000_000L, true, "RSA", 2048, "SHA256withRSA")
        val dropbearVulns = VulnerabilityReport(
            "cpe", listOf(VulnerabilityMatch(Cve("CVE-2020-36254", null, null, Cvss("3.1", 8.1, CvssSeverity.HIGH, null)), MatchConfidence.CONFIRMED_VERSION)), 30,
        )
        val router = Host(
            gw, isGateway = true,
            ports = listOf(
                tcp(22, ServiceFingerprint("ssh", "Dropbear SSH", "2019.78", confidence = Confidence.HIGH), dropbearVulns),
                tcp(80, ServiceFingerprint("http", evidence = "HTTP/1.1 200 OK\r\n\r\n<title>movistar</title>", confidence = Confidence.MEDIUM)),
                tcp(443, ServiceFingerprint("https", tls = TlsInfo("TLS 1.2", false, emptyList(), cert), confidence = Confidence.LOW)),
            ),
        )
        val findings = RuleEngine.evaluate(input(router))
        assertEquals(setOf(RuleIds.ROUTER_HTTP_ADMIN, RuleIds.TLS_CERT_EXPIRED, RuleIds.VULN_CVES), rules(findings))
        assertEquals(FindingSeverity.HIGH, findings.first { it.ruleId == RuleIds.VULN_CVES }.severity)
        assertEquals(listOf("1", "Dropbear SSH 2019.78"), findings.first { it.ruleId == RuleIds.VULN_CVES }.args)
    }

    @Test
    fun `http que redirige a https no es un hallazgo`() {
        val router = Host(gw, isGateway = true, ports = listOf(tcp(80, ServiceFingerprint("http", evidence = "HTTP/1.1 301 Moved\r\nLocation: https://192.168.1.1/\r\n\r\n"))))
        assertFalse(RuleIds.ROUTER_HTTP_ADMIN in rules(RuleEngine.evaluate(input(router))))
    }

    @Test
    fun `servicios peligrosos`() {
        val host = Host(
            nas,
            ports = listOf(
                tcp(23),
                tcp(445, ServiceFingerprint("smb", "SMB", extraInfo = "admite SMBv1")),
                tcp(5900, ServiceFingerprint("vnc", "VNC", extraInfo = "seguridad: 1 (None)")),
                tcp(6379, ServiceFingerprint("redis", "Redis", "7.0", extraInfo = "responde sin autenticación")),
                tcp(1883, ServiceFingerprint("mqtt", "MQTT broker", extraInfo = "acepta conexiones anónimas")),
                tcp(3306, ServiceFingerprint("mysql", "MySQL", "8.0.36")),
                tcp(5555),
                tcp(2375, ServiceFingerprint("http", "Docker Engine API", "24.0.7")),
                PortObservation(161, Protocol.UDP, PortState.OPEN, detail = "community public · Linux"),
            ),
        )
        val r = rules(RuleEngine.evaluate(input(host)))
        listOf(
            RuleIds.SVC_TELNET, RuleIds.SVC_SMBV1, RuleIds.SVC_VNC_NOAUTH, RuleIds.SVC_REDIS_NOAUTH, RuleIds.SVC_MQTT_NOAUTH,
            RuleIds.SVC_DB_EXPOSED, RuleIds.SVC_ADB, RuleIds.SVC_DOCKER_API, RuleIds.SVC_SNMP_PUBLIC,
        ).forEach { assertTrue(it in r, "Falta $it") }
        assertFalse(RuleIds.SVC_VNC in r, "VNC sin contraseña sustituye al aviso genérico")
        assertFalse(RuleIds.SVC_SMB_EXPOSED in r, "SMBv1 sustituye al aviso genérico")
    }

    @Test
    fun `kev y upnp y dns desconocido`() {
        val kevCve = Cve("CVE-2014-9222", null, null, Cvss("3.1", 9.8, CvssSeverity.CRITICAL, null), kev = KevInfo("2022-01-01", false))
        val host = Host(
            gw, isGateway = true,
            upnp = UpnpInfo(null, null, null, null, "urn:schemas-upnp-org:device:InternetGatewayDevice:1", null, null),
            ports = listOf(tcp(7547, ServiceFingerprint("http", "Allegro RomPager", "4.07"), VulnerabilityReport("c", listOf(VulnerabilityMatch(kevCve, MatchConfidence.PROBABLE)), 3))),
        )
        val findings = RuleEngine.evaluate(input(host, dns = listOf("192.168.1.1", "203.0.113.53")))
        assertEquals(setOf(RuleIds.UPNP_IGD, RuleIds.VULN_KEV, RuleIds.VULN_CVES, RuleIds.DNS_UNKNOWN), rules(findings))
        val kev = findings.first { it.ruleId == RuleIds.VULN_KEV }
        assertEquals(Confidence.MEDIUM, kev.confidence, "Coincidencia probable")
        assertEquals(FindingSeverity.CRITICAL, findings.first().severity, "Ordenados por gravedad")
    }

    @Test
    fun `dispositivo nuevo y claves por identidad`() {
        val tv = Host(nas, names = listOf(com.wgnetaudit.core.model.discovery.HostName("tv.local", com.wgnetaudit.core.model.discovery.NameSource.MDNS)), ports = listOf(tcp(23)))
        val findings = RuleEngine.evaluate(input(tv).copy(identities = mapOf(nas to "mdns:tv.local"), newDevices = setOf(nas)))
        val inv = findings.first { it.ruleId == RuleIds.INV_NEW_DEVICE }
        assertEquals(FindingSeverity.MEDIUM, inv.severity, "Nuevo y con Telnet")
        assertEquals("inv_new_device|mdns:tv.local", inv.key)
        assertTrue(findings.any { it.key == "svc_telnet|mdns:tv.local|23/tcp" })
    }

    @Test
    fun `claves estables y unicas`() {
        val findings = RuleEngine.evaluate(input(Host(nas, ports = listOf(tcp(23), tcp(2323)))))
        assertEquals(listOf("svc_telnet|192.168.1.6|23/tcp", "svc_telnet|192.168.1.6|2323/tcp"), findings.map { it.key })
    }
}

class ScoringTest {
    private fun f(sev: FindingSeverity, conf: Confidence = Confidence.HIGH, key: String = sev.name) =
        Finding(key, "r", sev, conf)

    @Test
    fun `nota y limite por criticos`() {
        assertEquals(100, Scoring.assess(emptyList()).score)
        assertEquals(Grade.A, Scoring.assess(emptyList()).grade)
        val one = Scoring.assess(listOf(f(FindingSeverity.MEDIUM), f(FindingSeverity.LOW, key = "l")))
        assertEquals(90, one.score)
        assertEquals(Grade.A, one.grade)
        val crit = Scoring.assess(listOf(f(FindingSeverity.CRITICAL, Confidence.LOW)))
        assertEquals(88, crit.score)
        assertEquals(Grade.D, crit.grade, "Un crítico limita a D")
        assertEquals(0, Scoring.assess(List(5) { f(FindingSeverity.CRITICAL, key = "c$it") }).score)
    }

    @Test
    fun `los riesgos aceptados no cuentan`() {
        val findings = listOf(f(FindingSeverity.CRITICAL, key = "k"))
        val assessment = Scoring.assess(findings, mapOf("k" to "Es mi servidor de pruebas"))
        assertEquals(100, assessment.score)
        assertEquals(Grade.A, assessment.grade)
        assertTrue(assessment.findings.single().accepted)
        assertEquals(0, assessment.count(FindingSeverity.CRITICAL))
    }
}
