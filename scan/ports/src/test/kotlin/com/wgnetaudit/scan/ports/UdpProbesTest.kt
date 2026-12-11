// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.ports

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.scan.discovery.TimingProfile
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import kotlin.concurrent.thread
import kotlin.random.Random

class SnmpCodecTest {

    @Test
    fun `codifica oid`() {
        assertArrayEquals(byteArrayOf(0x2B, 6, 1, 2, 1, 1, 1, 0), SnmpCodec.encodeOid("1.3.6.1.2.1.1.1.0"))
        assertArrayEquals(byteArrayOf(0x2B, 6, 1, 4, 1, 0x82.toByte(), 0x37), SnmpCodec.encodeOid("1.3.6.1.4.1.311"))
    }

    @Test
    fun `peticion get v2c conocida`() {
        val req = SnmpCodec.encodeGetRequest(SnmpCodec.VERSION_2C, "public", 1)
        val expected = byteArrayOf(
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 'p'.code.toByte(), 'u'.code.toByte(), 'b'.code.toByte(),
            'l'.code.toByte(), 'i'.code.toByte(), 'c'.code.toByte(), 0xA0.toByte(), 0x19, 0x02, 0x01, 0x01,
            0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x02,
            0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        )
        assertArrayEquals(expected, req)
    }

    /** Respuesta construida a mano: v2c, public, sysDescr = "Linux router 5.4". */
    fun response(value: String = "Linux router 5.4", requestId: Int = 1): ByteArray {
        fun tlv(tag: Int, content: ByteArray) = byteArrayOf(tag.toByte(), content.size.toByte()) + content
        val oid = SnmpCodec.encodeOid("1.3.6.1.2.1.1.1.0")
        val varbind = tlv(0x30, tlv(0x06, oid) + tlv(0x04, value.toByteArray()))
        val pdu = tlv(0xA2, tlv(0x02, byteArrayOf(requestId.toByte())) + tlv(0x02, byteArrayOf(0)) + tlv(0x02, byteArrayOf(0)) + tlv(0x30, varbind))
        return tlv(0x30, tlv(0x02, byteArrayOf(1)) + tlv(0x04, "public".toByteArray()) + pdu)
    }

    @Test
    fun `decodifica respuesta con sysDescr`() {
        val r = SnmpCodec.decodeResponse(response())
        assertEquals(SnmpResponse(1, "public", 1, 0, "Linux router 5.4"), r)
    }

    @Test
    fun `entrada aleatoria solo lanza SnmpFormatException`() {
        val random = Random(11)
        repeat(5_000) {
            try {
                SnmpCodec.decodeResponse(random.nextBytes(random.nextInt(0, 120)))
            } catch (_: SnmpFormatException) {
                // esperado
            }
        }
        assertThrows<SnmpFormatException> { SnmpCodec.decodeResponse(response().copyOf(20)) }
    }
}

class UdpProbeScannerTest {

    @Test
    fun `detecta servicio que responde y cuenta los que no`() = runBlocking {
        // Servidor "SNMP" falso en loopback que responde con sysDescr a cualquier petición.
        val server = DatagramSocket(0, InetAddress.getLoopbackAddress())
        val reply = SnmpCodecTest().response("Impresora HP")
        val responder = thread {
            val buf = ByteArray(1500)
            try {
                while (true) {
                    val p = DatagramPacket(buf, buf.size)
                    server.receive(p)
                    server.send(DatagramPacket(reply, reply.size, p.address, p.port))
                }
            } catch (_: Exception) {
                // socket cerrado al final del test
            }
        }
        val fakeSnmp = UdpProbeScanner.defaultProbes(snmpPublic = true).first { it.port == 161 }
        val probe = UdpProbe(server.localPort, "snmp", payloads = fakeSnmp.payloads, interpret = fakeSnmp.interpret)
        val silent = UdpProbe(9, "discard", payloads = { listOf(ByteArray(1)) }) { _, _ -> "nunca" }

        val results = UdpProbeScanner(listOf(probe, silent))
            .scan(listOf(Ipv4Address.parse("127.0.0.1")), TimingProfile.AGGRESSIVE)
            .toList()
        server.close()
        responder.join(1000)

        val result = results.single()
        assertEquals(2, result.probed)
        assertEquals(1, result.noResponse)
        val open = result.open.single()
        assertEquals(PortState.OPEN, open.state)
        assertEquals("community public · Impresora HP", open.detail)
    }

    @Test
    fun `sin snmp si el ajuste esta desactivado`() {
        val ports = UdpProbeScanner.defaultProbes(snmpPublic = false).map { it.port }
        assertEquals(listOf(53, 123, 137, 1900, 5353, 3702), ports)
        assertEquals(161, UdpProbeScanner.defaultProbes(snmpPublic = true)[3].port)
    }
}
