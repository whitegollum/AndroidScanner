// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.mqtt

import com.wgnetaudit.interact.FakeServer
import com.wgnetaudit.interact.LAN_HOST
import com.wgnetaudit.interact.LoopbackSockets
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.rtsp.Credentials
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream

class MqttClientTest {
    private fun publish(topic: String, payload: String, qos: Int = 0, retain: Boolean = false, id: Int = 7): ByteArray {
        val body = ByteArrayOutputStream()
        val t = topic.toByteArray()
        body.write(t.size shr 8)
        body.write(t.size and 0xFF)
        body.write(t)
        if (qos > 0) {
            body.write(id shr 8)
            body.write(id and 0xFF)
        }
        body.write(payload.toByteArray())
        return MqttCodec.packet(MqttCodec.PUBLISH, (qos shl 1) or (if (retain) 1 else 0), body.toByteArray())
    }

    @Test
    fun `codifica connect y subscribe segun la especificacion`() {
        val connect = MqttCodec.connect("id", "u", "p", 30)
        assertArrayEquals(
            byteArrayOf(0x10, 20, 0, 4, 'M'.code.toByte(), 'Q'.code.toByte(), 'T'.code.toByte(), 'T'.code.toByte(), 4, 0xC2.toByte(), 0, 30, 0, 2, 'i'.code.toByte(), 'd'.code.toByte(), 0, 1, 'u'.code.toByte(), 0, 1, 'p'.code.toByte()),
            connect,
        )
        val sub = MqttCodec.subscribe(1, listOf("#"))
        assertArrayEquals(byteArrayOf(0x82.toByte(), 6, 0, 1, 0, 1, '#'.code.toByte(), 0), sub)
        // Longitud de más de un byte.
        assertArrayEquals(byteArrayOf(0x30, 0x80.toByte(), 0x01), MqttCodec.packet(MqttCodec.PUBLISH, 0, ByteArray(128)).copyOf(3))
    }

    @Test
    fun `escucha anonima con mensajes retenidos y qos 1`() {
        val received = mutableListOf<MqttMessage>()
        val acks = mutableListOf<Int>()
        val server = FakeServer { conn ->
            val input = conn.socket.getInputStream()
            val out = conn.socket.getOutputStream()
            val connect = MqttCodec.read(input)!!
            assertEquals(MqttCodec.CONNECT, connect.type)
            assertEquals(0x02, connect.body[7].toInt()) // solo clean session: anónimo
            out.write(MqttCodec.packet(MqttCodec.CONNACK, 0, byteArrayOf(0, 0)))
            val sub = MqttCodec.read(input)!!
            assertEquals(MqttCodec.SUBSCRIBE, sub.type)
            // Un retenido llega antes del SUBACK.
            out.write(publish("casa/salon/temp", "21.5", retain = true))
            out.write(MqttCodec.packet(MqttCodec.SUBACK, 0, byteArrayOf(0, 1, 0, 0)))
            out.write(publish("casa/puerta", "abierta", qos = 1, id = 42))
            out.flush()
            val ack = MqttCodec.read(input)!!
            acks += ack.type
            acks += MqttCodec.packetId(ack)
            val last = MqttCodec.read(input)!!
            acks += last.type
        }
        MqttClient(LAN_HOST, server.port, sockets = LoopbackSockets).use { client ->
            assertFalse(client.connect(null))
            assertEquals(listOf(0, 0), client.subscribe(listOf("#", "\$SYS/#")))
            client.listen(maxDurationMs = 5000, keepListening = { received.size < 2 }) { received += it }
        }
        server.finish()
        assertEquals(listOf("casa/salon/temp", "casa/puerta"), received.map { it.topic })
        assertTrue(received[0].retained)
        assertEquals("abierta", received[1].payload.toString(Charsets.UTF_8))
        assertEquals(listOf(MqttCodec.PUBACK, 42, MqttCodec.DISCONNECT), acks)
    }

    @Test
    fun `credenciales rechazadas`() {
        val server = FakeServer { conn ->
            val connect = MqttCodec.read(conn.socket.getInputStream())!!
            assertEquals(0xC2, connect.body[7].toInt() and 0xFF)
            conn.socket.getOutputStream().write(MqttCodec.packet(MqttCodec.CONNACK, 0, byteArrayOf(0, 5)))
        }
        val e = assertThrows<MqttRefusedException> { MqttClient(LAN_HOST, server.port, sockets = LoopbackSockets).connect(Credentials("admin", "x")) }
        server.finish()
        assertTrue(e.notAuthorized)
    }

    @Test
    fun `paquetes malformados`() {
        assertThrows<ProtocolException> { MqttCodec.read(byteArrayOf(0x30, 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()).inputStream()) }
        assertThrows<ProtocolException> { MqttCodec.read(byteArrayOf(0x30, 0x80.toByte(), 0x80.toByte(), 0x40).inputStream()) }
        assertThrows<ProtocolException> { MqttCodec.parsePublish(MqttPacket(MqttCodec.PUBLISH, 0, byteArrayOf(0, 9, 1))) }
        assertThrows<ProtocolException> { MqttCodec.parsePublish(MqttPacket(MqttCodec.PUBLISH, 6, byteArrayOf(0, 0))) }
    }
}
