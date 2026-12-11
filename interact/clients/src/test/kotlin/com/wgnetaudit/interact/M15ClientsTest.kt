// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.discovery.ServiceFingerprint
import com.wgnetaudit.core.model.discovery.TlsInfo
import com.wgnetaudit.interact.shell.RawTcpClient
import com.wgnetaudit.interact.wol.DatagramSender
import com.wgnetaudit.interact.wol.WakeOnLan
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.DataInputStream

class RawTcpTest {
    @Test
    fun `no envia nada al conectar y respeta el fin de linea vigente`() {
        var crlf = true
        FakeServer { conn ->
            val out = conn.socket.getOutputStream()
            out.write("\u001B[1m220 listo\u001B[0m\r\n".toByteArray())
            out.flush()
            val input = DataInputStream(conn.socket.getInputStream())
            val first = ByteArray(6).also(input::readFully)
            check(first.contentEquals("HELP\r\n".toByteArray())) { "Primera línea: ${String(first)}" }
            val second = ByteArray(5).also(input::readFully)
            check(second.contentEquals("QUIT\n".toByteArray())) { "Segunda línea: ${String(second)}" }
            val third = input.read()
            check(third == 3) { "Se esperaba Ctrl+C" }
        }.use { server ->
            RawTcpClient(LoopbackSockets).connect(LAN_HOST, server.port) { crlf }.use { s ->
                assertTrue(s.localEcho)
                assertEquals("220 listo\n", s.read())
                s.send("HELP")
                crlf = false
                s.send("QUIT")
                s.sendControl(3)
                assertThrows<IllegalArgumentException> { s.send("a\nb") }
            }
            server.finish()
        }
        assertThrows<IllegalArgumentException> { RawTcpClient(LoopbackSockets).connect(Ipv4Address.parse("8.8.8.8"), 25) }
    }

    @Test
    fun `cualquier puerto tcp sin cliente ni tls ofrece terminal tcp`() {
        fun tcp(port: Int, hint: String?, fp: ServiceFingerprint? = null) = PortObservation(port, Protocol.TCP, PortState.OPEN, serviceHint = hint, fingerprint = fp)
        assertEquals(listOf(InteractionKind.TCP), InteractiveServices.forPort(LAN_HOST, tcp(25, "smtp")).map { it.kind })
        assertEquals(listOf(InteractionKind.TCP), InteractiveServices.forPort(LAN_HOST, tcp(31337, null)).map { it.kind })
        val tls = ServiceFingerprint("imaps", tls = TlsInfo("TLS 1.3", false, emptyList(), null))
        assertTrue(InteractiveServices.forPort(LAN_HOST, tcp(993, "imaps", tls)).isEmpty())
        assertEquals(listOf(InteractionKind.WEB), InteractiveServices.forPort(LAN_HOST, tcp(80, "http")).map { it.kind })
    }
}

class WakeOnLanTest {
    @Test
    fun `normaliza y valida direcciones mac`() {
        assertEquals("00:11:22:aa:bb:cc", WakeOnLan.parseMac("00-11-22-AA-BB-CC"))
        assertEquals("00:11:22:aa:bb:cc", WakeOnLan.parseMac(" 0011.22aa.bbcc "))
        assertEquals("00:11:22:aa:bb:cc", WakeOnLan.parseMac("001122aabbcc"))
        assertNull(WakeOnLan.parseMac("00:11:22:aa:bb"))
        assertNull(WakeOnLan.parseMac("00:11:22:aa:bb:zz"))
        assertNull(WakeOnLan.parseMac("00:00:00:00:00:00"))
        assertNull(WakeOnLan.parseMac("ff:ff:ff:ff:ff:ff"))
        assertNull(WakeOnLan.parseMac("01:00:5e:00:00:01"))
    }

    @Test
    fun `paquete magico y envio a los dos broadcast`() {
        val packet = WakeOnLan.magicPacket("00:11:22:aa:bb:cc")
        assertEquals(102, packet.size)
        assertTrue(packet.take(6).all { it == 0xFF.toByte() })
        val mac = byteArrayOf(0x00, 0x11, 0x22, 0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte())
        for (i in 0 until 16) assertArrayEquals(mac, packet.copyOfRange(6 + i * 6, 12 + i * 6))

        val sent = mutableListOf<Pair<Ipv4Address, Int>>()
        WakeOnLan.wake("00:11:22:aa:bb:cc", Ipv4Cidr.parse("192.168.1.0/24"), DatagramSender { t, p, payload ->
            check(payload.contentEquals(packet))
            sent += t to p
        }, pauseMs = 0)
        assertEquals(6, sent.size)
        assertEquals(setOf(Ipv4Address.parse("192.168.1.255"), Ipv4Address.parse("255.255.255.255")), sent.map { it.first }.toSet())
        assertTrue(sent.all { it.second == 9 })
        assertThrows<IllegalArgumentException> { WakeOnLan.wake("00:11:22:aa:bb:cc", Ipv4Cidr.parse("8.8.8.0/24"), { _, _, _ -> }, 0) }
        assertThrows<IllegalArgumentException> { WakeOnLan.magicPacket("nope") }
    }
}
