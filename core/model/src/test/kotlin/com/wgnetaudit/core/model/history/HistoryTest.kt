// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.history

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.HostName
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.discovery.UpnpInfo
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class HostIdentityTest {
    private val ip = Ipv4Address.parse("192.168.1.40")

    @Test
    fun `prioridad de identificadores`() {
        assertEquals("gateway", HostIdentity.keyOf(Host(ip, isGateway = true)))
        assertEquals("udn:uuid:abc", HostIdentity.keyOf(Host(ip, upnp = UpnpInfo(null, null, null, null, null, "uuid:ABC", null), names = listOf(HostName("tv.local", NameSource.MDNS)))))
        assertEquals("mdns:tv.local", HostIdentity.keyOf(Host(ip, names = listOf(HostName("NAS", NameSource.NETBIOS), HostName("TV.local.", NameSource.MDNS)))))
        assertEquals("netbios:nas", HostIdentity.keyOf(Host(ip, names = listOf(HostName("NAS", NameSource.NETBIOS)))))
        assertEquals("mac:00:1a:2b:3c:4d:5e", HostIdentity.keyOf(Host(ip, mac = "00:1A:2B:3C:4D:5E")))
        assertEquals("ip:192.168.1.40", HostIdentity.keyOf(Host(ip, mac = "da:a1:19:00:00:01")), "MAC aleatorizada no sirve")
    }
}

class ScanDiffTest {
    private fun ip(n: Int) = Ipv4Address.parse("192.168.1.$n")
    private fun tcp(p: Int) = PortObservation(p, Protocol.TCP, PortState.OPEN)
    private fun snap(hosts: List<Host>, findings: List<Finding> = emptyList(), score: Int? = null) =
        ScanSnapshot(networkKey = "n", networkName = null, target = "192.168.1.0/24", gateway = ip(1), startedAtMillis = 0, finishedAtMillis = 1, hosts = hosts, findings = findings, score = score, identities = HostIdentity.identities(hosts).mapKeys { it.key.toString() })

    @Test
    fun `empareja por identidad aunque cambie la ip`() {
        val nasBefore = Host(ip(6), names = listOf(HostName("nas.local", NameSource.MDNS)), ports = listOf(tcp(22), tcp(80)))
        val nasAfter = Host(ip(9), names = listOf(HostName("nas.local", NameSource.MDNS)), ports = listOf(tcp(22), tcp(445)))
        val phone = Host(ip(20), names = listOf(HostName("phone.local", NameSource.MDNS)))
        val printer = Host(ip(30), names = listOf(HostName("printer.local", NameSource.MDNS)))
        val f1 = Finding("svc_ftp|x|21/tcp", "svc_ftp", FindingSeverity.MEDIUM, Confidence.HIGH)
        val f2 = Finding("svc_smb|x|445/tcp", "svc_smb_exposed", FindingSeverity.LOW, Confidence.HIGH)

        val diff = ScanDiff.compute(snap(listOf(nasBefore, printer), listOf(f1), 80), snap(listOf(nasAfter, phone), listOf(f2), 90))
        assertEquals(listOf(phone), diff.newHosts)
        assertEquals(listOf(printer), diff.goneHosts)
        assertEquals(listOf(PortChanges(nasAfter, listOf("445/tcp"), listOf("80/tcp"))), diff.portChanges)
        assertEquals(listOf(f2), diff.newFindings)
        assertEquals(listOf(f1), diff.resolvedFindings)
        assertEquals(80, diff.scoreBefore)
        assertEquals(90, diff.scoreAfter)
    }

    @Test
    fun `sin cambios`() {
        val h = Host(ip(5), ports = listOf(tcp(22)))
        assertTrue(ScanDiff.compute(snap(listOf(h)), snap(listOf(h))).isEmpty)
    }

    @Test
    fun `la instantanea se serializa ida y vuelta`() {
        val s = snap(listOf(Host(ip(5), ports = listOf(tcp(22)), names = listOf(HostName("a", NameSource.MDNS)))), score = 77)
        val json = Json.encodeToString(ScanSnapshot.serializer(), s)
        assertTrue(json.contains("\"192.168.1.5\""))
        assertEquals(s, Json.decodeFromString(ScanSnapshot.serializer(), json))
    }
}
