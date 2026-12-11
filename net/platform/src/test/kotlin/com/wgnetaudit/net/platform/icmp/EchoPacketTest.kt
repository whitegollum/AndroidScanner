// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform.icmp

import com.wgnetaudit.core.common.net.Ipv4Address
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class EchoPacketTest {
    private val target = Ipv4Address.parse("192.168.1.77")

    @Test
    fun `la suma de comprobacion del paquete valida a cero`() {
        val packet = EchoPacket.request(5, target, 123_456_789L)
        assertEquals(0, EchoPacket.checksum(packet))
    }

    @Test
    fun `la respuesta devuelve destino e instante de envio`() {
        val reply = EchoPacket.request(1, target, 987_654_321L).also { it[0] = 0 }
        assertEquals(EchoPacket.Reply(target, 987_654_321L), EchoPacket.parseReply(reply, reply.size))
    }

    @Test
    fun `ignora peticiones, paquetes cortos o ajenos`() {
        val request = EchoPacket.request(1, target, 1L)
        assertNull(EchoPacket.parseReply(request, request.size))
        val reply = request.copyOf().also { it[0] = 0 }
        assertNull(EchoPacket.parseReply(reply, 10))
        reply[8] = 'X'.code.toByte()
        assertNull(EchoPacket.parseReply(reply, reply.size))
    }
}
