// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class HostTest {
    private val ip = Ipv4Address.parse("192.168.1.20")

    @Test
    fun `nombre visible prefiere upnp, luego instancia mdns, luego hostname`() {
        val names = listOf(HostName("salon.local", NameSource.MDNS), HostName("SALON-PC", NameSource.NETBIOS))
        assertEquals("salon", Host(ip, names = names).displayName)
        assertEquals("Tele salón", Host(ip, names = names, services = listOf(AnnouncedService("_googlecast._tcp", "Tele salón", 8009))).displayName)
        assertEquals(
            "Bravia",
            Host(ip, names = names, upnp = UpnpInfo("Bravia", "Sony", "KD-55", null, null, null, null)).displayName,
        )
        assertNull(Host(ip).displayName)
    }

    @Test
    fun `fabricante y modelo desde upnp o txt`() {
        assertEquals("Sony KD-55", Host(ip, upnp = UpnpInfo(null, "Sony", "KD-55", null, null, null, null)).vendorModel)
        assertEquals("HP LaserJet", Host(ip, txt = mapOf("usb_MFG" to "HP", "ty" to "LaserJet")).vendorModel)
        assertNull(Host(ip).vendorModel)
    }
}

class DeviceTypeClassifierTest {
    private val ip = Ipv4Address.parse("192.168.1.20")

    private fun svc(type: String) = AnnouncedService(type, null, null)

    @Test
    fun `gateway y propio dispositivo`() {
        assertEquals(DeviceType.ROUTER, DeviceTypeClassifier.classify(Host(ip, isGateway = true)))
        assertEquals(DeviceType.PHONE, DeviceTypeClassifier.classify(Host(ip, isSelf = true)))
    }

    @Test
    fun `servicios mdns caracteristicos`() {
        assertEquals(DeviceType.PRINTER, DeviceTypeClassifier.classify(Host(ip, services = listOf(svc("_ipp._tcp")))))
        assertEquals(DeviceType.TV, DeviceTypeClassifier.classify(Host(ip, services = listOf(svc("_googlecast._tcp")))))
        assertEquals(DeviceType.SPEAKER, DeviceTypeClassifier.classify(Host(ip, services = listOf(svc("_raop._tcp")))))
        assertEquals(DeviceType.IOT, DeviceTypeClassifier.classify(Host(ip, services = listOf(svc("_hap._tcp")))))
        assertEquals(DeviceType.COMPUTER, DeviceTypeClassifier.classify(Host(ip, services = listOf(svc("_smb._tcp")))))
    }

    @Test
    fun `tipo upnp`() {
        val igd = UpnpInfo(null, null, null, null, "urn:schemas-upnp-org:device:InternetGatewayDevice:1", null, null)
        assertEquals(DeviceType.ROUTER, DeviceTypeClassifier.classify(Host(ip, upnp = igd)))
    }

    @Test
    fun `sin pistas es desconocido`() {
        assertEquals(DeviceType.UNKNOWN, DeviceTypeClassifier.classify(Host(ip)))
    }
}

class FingerprintClassificationTest {
    private val ip = Ipv4Address.parse("192.168.1.30")

    private fun tcp(port: Int, fp: ServiceFingerprint? = null) = PortObservation(port, Protocol.TCP, PortState.OPEN, fingerprint = fp)

    @Test
    fun `el tipo de la firma gana a los puertos`() {
        val host = Host(ip, ports = listOf(tcp(445), tcp(80, ServiceFingerprint("http", "HP printer web", deviceType = DeviceType.PRINTER, confidence = Confidence.HIGH))))
        assertEquals(DeviceType.PRINTER, DeviceTypeClassifier.classify(host))
    }

    @Test
    fun `puertos caracteristicos como ultimo recurso`() {
        assertEquals(DeviceType.CAMERA, DeviceTypeClassifier.classify(Host(ip, ports = listOf(tcp(554)))))
        assertEquals(DeviceType.PRINTER, DeviceTypeClassifier.classify(Host(ip, ports = listOf(tcp(9100)))))
        assertEquals(DeviceType.COMPUTER, DeviceTypeClassifier.classify(Host(ip, ports = listOf(tcp(445)))))
        val camera = PortObservation(3702, Protocol.UDP, PortState.OPEN, detail = "dn:NetworkVideoTransmitter")
        assertEquals(DeviceType.CAMERA, DeviceTypeClassifier.classify(Host(ip, ports = listOf(camera))))
    }

    @Test
    fun `sistema operativo desde firmas, snmp y puertos`() {
        val ubuntu = ServiceFingerprint("ssh", "OpenSSH", os = "Ubuntu Linux")
        assertEquals("Ubuntu Linux", OsClassifier.classify(Host(ip, ports = listOf(tcp(22, ubuntu)))))
        val snmp = PortObservation(161, Protocol.UDP, PortState.OPEN, detail = "community public · Linux router 5.4.0")
        assertEquals("Linux", OsClassifier.classify(Host(ip, ports = listOf(snmp))))
        assertEquals("Windows", OsClassifier.classify(Host(ip, ports = listOf(tcp(3389)))))
        assertEquals("iOS / iPadOS", OsClassifier.classify(Host(ip, ports = listOf(tcp(62078)))))
        assertEquals(null, OsClassifier.classify(Host(ip)))
    }
}
