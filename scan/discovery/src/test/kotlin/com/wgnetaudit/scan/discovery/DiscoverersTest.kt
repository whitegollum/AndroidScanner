// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.discovery.AnnouncedService
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.HostName
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.scan.discovery.codec.DnsMessage
import com.wgnetaudit.scan.discovery.codec.DnsRData
import com.wgnetaudit.scan.discovery.codec.DnsRecord
import com.wgnetaudit.scan.discovery.codec.DnsType
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.ConnectException
import java.net.ServerSocket

class TcpPingerTest {
    private val h1 = Ipv4Address.parse("192.168.1.10")
    private val h2 = Ipv4Address.parse("192.168.1.11")
    private val h3 = Ipv4Address.parse("192.168.1.12")
    private val h4 = Ipv4Address.parse("192.168.1.13")

    @Test
    fun `abierto o rechazado es vivo, inalcanzable o timeout no`() = runBlocking {
        val outcomes = mapOf(
            h1 to mapOf(80 to ConnectOutcome.OPEN),
            h2 to mapOf(80 to ConnectOutcome.TIMEOUT, 443 to ConnectOutcome.REFUSED),
            h3 to mapOf(80 to ConnectOutcome.UNREACHABLE),
            h4 to mapOf(80 to ConnectOutcome.TIMEOUT, 443 to ConnectOutcome.TIMEOUT),
        )
        val pinger = TcpPinger { host, port, _ -> outcomes[host]?.get(port) ?: ConnectOutcome.TIMEOUT }
        val alive = pinger.ping(listOf(h1, h2, h3, h4), listOf(80, 443), TimingProfile.NORMAL).toList()
        assertEquals(setOf(h1, h2), alive.map { it.ip }.toSet())
        assertTrue(alive.all { it.method == DiscoveryMethod.TCP_PING })
    }

    @Test
    fun `conexion real a loopback abierto y cerrado`() {
        ServerSocket(0).use { server ->
            val open = TcpPinger.blockingConnect(Ipv4Address.parse("127.0.0.1"), server.localPort, 1000)
            assertEquals(ConnectOutcome.OPEN, open)
        }
        val freePort = ServerSocket(0).use { it.localPort }
        assertEquals(ConnectOutcome.REFUSED, TcpPinger.blockingConnect(Ipv4Address.parse("127.0.0.1"), freePort, 1000))
    }

    @Test
    fun `clasifica mensajes de error de android`() {
        assertEquals(ConnectOutcome.REFUSED, TcpPinger.classify(ConnectException("failed to connect to /192.168.1.5 (port 80): connect failed: ECONNREFUSED (Connection refused)")))
        assertEquals(ConnectOutcome.UNREACHABLE, TcpPinger.classify(ConnectException("connect failed: EHOSTUNREACH (No route to host)")))
        assertEquals(ConnectOutcome.TIMEOUT, TcpPinger.classify(ConnectException("connect failed: ETIMEDOUT (Connection timed out)")))
    }
}

class MdnsInterpretTest {
    private val scope = Ipv4Cidr.parse("192.168.1.0/24")
    private val source = Ipv4Address.parse("192.168.1.50")

    private fun msg(vararg records: DnsRecord) = DnsMessage(0, true, 0, emptyList(), records.toList(), emptyList(), emptyList())

    @Test
    fun `respuesta con ptr, srv, txt y a`() {
        val result = MdnsDiscoverer.interpret(
            source,
            msg(
                DnsRecord("_googlecast._tcp.local", DnsType.PTR, 120, DnsRData.Ptr("Tele._googlecast._tcp.local")),
                DnsRecord("Tele._googlecast._tcp.local", DnsType.SRV, 120, DnsRData.Srv(0, 0, 8009, "tele.local")),
                DnsRecord("Tele._googlecast._tcp.local", DnsType.TXT, 120, DnsRData.Txt(listOf("md=Chromecast", "id=secreto"))),
                DnsRecord("tele.local", DnsType.A, 120, DnsRData.A(source)),
            ),
            scope,
        )
        assertTrue(DiscoveryHit.Alive(source, DiscoveryMethod.MDNS) in result.hits)
        assertTrue(DiscoveryHit.Name(source, HostName("tele.local", NameSource.MDNS)) in result.hits)
        val services = result.hits.filterIsInstance<DiscoveryHit.Services>().single()
        assertEquals(listOf(AnnouncedService("_googlecast._tcp", "Tele", 8009)), services.services)
        assertEquals(mapOf("md" to "Chromecast"), services.txt, "Solo se guardan claves de fabricante/modelo")
    }

    @Test
    fun `limpia sufijos de presentacion de device-info`() {
        assertEquals("MacPro7,1", MdnsDiscoverer.cleanTxtValue("MacPro7,1@ECOLOR=226,226,224"))
        assertEquals("Chromecast", MdnsDiscoverer.cleanTxtValue("Chromecast"))
        assertNull(MdnsDiscoverer.cleanTxtValue("@ECOLOR=1,2,3"))
    }

    @Test
    fun `meta consulta devuelve tipos nuevos`() {
        val result = MdnsDiscoverer.interpret(
            source,
            msg(DnsRecord(MdnsDiscoverer.SERVICES_META, DnsType.PTR, 120, DnsRData.Ptr("_sleep-proxy._udp.local"))),
            scope,
        )
        assertEquals(setOf("_sleep-proxy._udp.local"), result.discoveredTypes)
    }

    @Test
    fun `registros A fuera de la subred se ignoran`() {
        val result = MdnsDiscoverer.interpret(
            source,
            msg(DnsRecord("x.local", DnsType.A, 120, DnsRData.A(Ipv4Address.parse("10.9.9.9")))),
            scope,
        )
        assertEquals(listOf<DiscoveryHit>(DiscoveryHit.Alive(source, DiscoveryMethod.MDNS)), result.hits)
    }
}

class MiscDiscoveryTest {

    @Test
    fun `ssdp solo descarga del mismo host por http`() {
        val src = Ipv4Address.parse("192.168.1.1")
        assertTrue(SsdpDiscoverer.isSafeLocation("http://192.168.1.1:5000/rootDesc.xml", src))
        assertFalse(SsdpDiscoverer.isSafeLocation("http://192.168.1.2/desc.xml", src))
        assertFalse(SsdpDiscoverer.isSafeLocation("http://evil.example.com/desc.xml", src))
        assertFalse(SsdpDiscoverer.isSafeLocation("https://192.168.1.1/desc.xml", src))
        assertFalse(SsdpDiscoverer.isSafeLocation("file:///etc/passwd", src))
    }

    @Test
    fun `mini http parsea 200, chunked y rechaza otros estados`() {
        assertEquals("<root/>", MiniHttpClient.parse("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n<root/>".toByteArray()))
        assertEquals("<root/>", MiniHttpClient.parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n<ro\r\n4\r\not/>\r\n0\r\n\r\n".toByteArray()))
        assertNull(MiniHttpClient.parse("HTTP/1.1 404 Not Found\r\n\r\nnope".toByteArray()))
        assertNull(MiniHttpClient.parse("basura".toByteArray()))
    }

    @Test
    fun `rtt de la salida de ping`() {
        assertEquals(1.23, ExecPingSweeper.parseRtt("64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.23 ms"))
        assertNull(ExecPingSweeper.parseRtt("1 packets transmitted, 0 received"))
    }

    @Test
    fun `tabla arp`(@TempDir dir: File) {
        val file = File(dir, "arp").apply {
            writeText(
                """
                IP address       HW type     Flags       HW address            Mask     Device
                192.168.1.1      0x1         0x2         a4:2b:b0:11:22:33     *        wlan0
                192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        wlan0
                10.0.0.1         0x1         0x2         11:22:33:44:55:66     *        rmnet0
                """.trimIndent(),
            )
        }
        val hits = ArpTableReader(file).read(Ipv4Cidr.parse("192.168.1.0/24"))
        assertEquals(listOf(DiscoveryHit.Mac(Ipv4Address.parse("192.168.1.1"), "a4:2b:b0:11:22:33", DiscoveryMethod.ARP_OPPORTUNISTIC)), hits)
        assertEquals(emptyList<DiscoveryHit.Mac>(), ArpTableReader(File(dir, "no-existe")).read(Ipv4Cidr.parse("192.168.1.0/24")))
    }
}
