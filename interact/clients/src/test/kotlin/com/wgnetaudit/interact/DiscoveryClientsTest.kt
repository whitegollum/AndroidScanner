// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.model.discovery.AnnouncedService
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.discovery.ServiceFingerprint
import com.wgnetaudit.interact.mdns.MdnsClient
import com.wgnetaudit.interact.net.UdpExchange
import com.wgnetaudit.interact.netbios.NetbiosClient
import com.wgnetaudit.interact.netbios.NetbiosRole
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream

/** Respuestas DNS de prueba (mDNS) codificadas a mano. */
object DnsAnswers {
    private fun ByteArrayOutputStream.u16(v: Int) {
        write(v shr 8 and 0xFF)
        write(v and 0xFF)
    }

    private fun ByteArrayOutputStream.name(n: String) {
        n.split('.').forEach {
            val b = it.toByteArray()
            write(b.size)
            write(b)
        }
        write(0)
    }

    sealed interface R { val name: String }
    data class Ptr(override val name: String, val target: String) : R
    data class Srv(override val name: String, val port: Int, val target: String) : R
    data class Txt(override val name: String, val entries: List<String>) : R
    data class A(override val name: String, val ip: String) : R

    fun response(id: Int, records: List<R>): ByteArray {
        val out = ByteArrayOutputStream()
        out.u16(id)
        out.u16(0x8400)
        out.u16(0)
        out.u16(records.size)
        out.u16(0)
        out.u16(0)
        records.forEach { r ->
            out.name(r.name)
            val data = ByteArrayOutputStream()
            val type = when (r) {
                is Ptr -> 12.also { data.name(r.target) }
                is Srv -> 33.also { data.u16(0); data.u16(0); data.u16(r.port); data.name(r.target) }
                is Txt -> 16.also { r.entries.forEach { e -> data.write(e.length); data.write(e.toByteArray()) } }
                is A -> 1.also { r.ip.split('.').forEach { data.write(it.toInt()) } }
            }
            out.u16(type)
            out.u16(1)
            out.write(byteArrayOf(0, 0, 0, 120))
            out.u16(data.size())
            out.write(data.toByteArray())
        }
        return out.toByteArray()
    }
}

class DiscoveryClientsTest {
    /** Respuesta NBSTAT de un Windows con usuario conectado. */
    private fun nbstat(id: Int): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) { out.write(v shr 8); out.write(v and 0xFF) }
        u16(id); u16(0x8400); u16(0); u16(1); u16(0); u16(0)
        out.write(0x20); out.write(ByteArray(32) { 'A'.code.toByte() }); out.write(0)
        u16(0x21); u16(1); out.write(byteArrayOf(0, 0, 0, 0))
        val names = listOf(
            Triple("PC-SALON", 0x00, 0x0400),
            Triple("WORKGROUP", 0x00, 0x8400),
            Triple("PC-SALON", 0x20, 0x0400),
            Triple("PC-SALON", 0x03, 0x0400),
            Triple("ANA", 0x03, 0x0400),
            Triple("WORKGROUP", 0x1E, 0x8400),
        )
        val rdata = ByteArrayOutputStream()
        rdata.write(names.size)
        names.forEach { (n, suffix, flags) ->
            rdata.write(n.padEnd(15).toByteArray())
            rdata.write(suffix)
            rdata.write(flags shr 8); rdata.write(flags and 0xFF)
        }
        rdata.write(byteArrayOf(0x00, 0x11, 0x22, 0x33, 0x44, 0x55))
        rdata.write(ByteArray(40))
        u16(rdata.size())
        out.write(rdata.toByteArray())
        return out.toByteArray()
    }

    @Test
    fun `netbios lista nombres, papeles, usuarios y mac`() {
        val udp = UdpExchange { _, port, payload, multicast, _ ->
            assertEquals(137, port)
            assertEquals(null, multicast)
            val id = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
            listOf(nbstat(id))
        }
        val report = NetbiosClient(LAN_HOST, udp).query()
        assertEquals("PC-SALON", report.computer)
        assertEquals("WORKGROUP", report.workgroup)
        assertTrue(report.sharesFiles)
        assertEquals(listOf("ANA"), report.users)
        assertEquals("00:11:22:33:44:55", report.mac)
        assertEquals(NetbiosRole.BROWSER_ELECTION, report.names.last().role)
        assertEquals("<1E>", report.names.last().suffixHex)
    }

    @Test
    fun `mdns unicast lista servicios con txt y direcciones`() {
        val udp = UdpExchange { host, port, payload, _, _ ->
            assertEquals(LAN_HOST, host)
            assertEquals(5353, port)
            val id = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
            val query = String(payload, Charsets.ISO_8859_1)
            val records = when {
                "_services" in query -> listOf(DnsAnswers.Ptr("_services._dns-sd._udp.local", "_esphomelib._tcp.local"))
                "\u0004Luz1" in query -> emptyList()
                "_esphomelib" in query -> listOf(
                    DnsAnswers.Ptr("_esphomelib._tcp.local", "Luz1._esphomelib._tcp.local"),
                    DnsAnswers.Srv("Luz1._esphomelib._tcp.local", 6053, "luz1.local"),
                    DnsAnswers.Txt("Luz1._esphomelib._tcp.local", listOf("version=2024.6.1", "mac=aabbccddeeff", "platform=ESP32")),
                )
                "\u0004luz1" in query -> listOf(DnsAnswers.A("luz1.local", "192.168.1.10"))
                else -> emptyList()
            }
            listOf(DnsAnswers.response(id, records))
        }
        val report = MdnsClient(LAN_HOST, udp).inspect(listOf("_http._tcp"))
        assertTrue(report.answered)
        val s = report.services.single()
        assertEquals("_esphomelib._tcp", s.type)
        assertEquals("Luz1", s.instance)
        assertEquals(6053, s.port)
        assertEquals(listOf("version=2024.6.1", "mac=aabbccddeeff", "platform=ESP32"), s.txt)
        assertEquals(listOf(LAN_HOST), s.addresses)
        assertEquals(listOf("_http._tcp"), report.emptyTypes)
    }

    @Test
    fun `mdns sin respuesta`() {
        val report = MdnsClient(LAN_HOST, { _, _, _, _, _ -> emptyList() }).inspect()
        assertFalse(report.answered)
        assertTrue(report.services.isEmpty())
        assertEquals("_ipp._tcp.local", MdnsClient.normalizeType("_V1._sub._ipp._tcp."))
    }

    @Test
    fun `acciones de dispositivo del informe real`() {
        fun kinds(h: Host) = InteractiveServices.forDevice(h).map { it.kind }.toSet()
        val windows = Host(
            LAN_HOST,
            methods = setOf(DiscoveryMethod.ICMP, DiscoveryMethod.NETBIOS),
            ports = listOf(PortObservation(445, Protocol.TCP, PortState.OPEN, serviceHint = "smb")),
        )
        assertEquals(setOf(InteractionKind.NETBIOS), kinds(windows))
        val tv = Host(
            LAN_HOST,
            methods = setOf(DiscoveryMethod.MDNS),
            services = listOf(AnnouncedService("_googlecast._tcp", null, 8009)),
        )
        assertEquals(setOf(InteractionKind.MDNS, InteractionKind.CAST), kinds(tv))
        val esp = Host(LAN_HOST, services = listOf(AnnouncedService("_esphomelib._tcp", null, 6053)))
        assertEquals(6053, InteractiveServices.forDevice(esp).first { it.kind == InteractionKind.ESPHOME }.port)
        assertEquals(listOf("_esphomelib._tcp"), InteractiveServices.forDevice(esp).first { it.kind == InteractionKind.MDNS }.hints)
        val shelly = Host(
            LAN_HOST,
            ports = listOf(PortObservation(80, Protocol.TCP, PortState.OPEN, fingerprint = ServiceFingerprint("http", extraInfo = "título «Shelly Web Admin»"))),
        )
        assertEquals(setOf(InteractionKind.SHELLY), kinds(shelly))
    }
}
