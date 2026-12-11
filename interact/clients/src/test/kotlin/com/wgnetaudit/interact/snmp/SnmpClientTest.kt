// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.snmp

import com.wgnetaudit.interact.LAN_HOST
import com.wgnetaudit.interact.ProtocolException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.math.BigInteger

/** Codifica respuestas como lo haría un agente, reutilizando el códec con un PDU de respuesta. */
private object Agent {
    fun response(request: ByteArray, binds: List<VarBind>, errorStatus: Int = 0): ByteArray {
        val req = SnmpBer.decode(request)
        return encode(req.version, req.community, req.requestId, binds, errorStatus)
    }

    // BER mínimo para construir respuestas de prueba con valores tipados.
    private fun tlv(tag: Int, c: ByteArray): ByteArray {
        val len = when {
            c.size < 0x80 -> byteArrayOf(c.size.toByte())
            c.size < 0x100 -> byteArrayOf(0x81.toByte(), c.size.toByte())
            else -> byteArrayOf(0x82.toByte(), (c.size shr 8).toByte(), c.size.toByte())
        }
        return byteArrayOf(tag.toByte()) + len + c
    }

    private fun int(v: Long): ByteArray = tlv(0x02, BigInteger.valueOf(v).toByteArray())

    private fun value(v: SnmpValue): ByteArray = when (v) {
        is SnmpValue.OctetString -> tlv(0x04, v.bytes)
        is SnmpValue.Integer -> int(v.value)
        is SnmpValue.TimeTicks -> tlv(0x43, BigInteger.valueOf(v.hundredths).toByteArray())
        is SnmpValue.Counter64 -> tlv(0x46, v.value.toByteArray())
        is SnmpValue.IpAddress -> tlv(0x40, v.address.split('.').map { it.toInt().toByte() }.toByteArray())
        is SnmpValue.ObjectId -> tlv(0x06, SnmpBer.encodeOid(v.oid))
        SnmpValue.EndOfMibView -> tlv(0x82, ByteArray(0))
        else -> tlv(0x05, ByteArray(0))
    }

    fun encode(version: Int, community: String, id: Int, binds: List<VarBind>, errorStatus: Int = 0): ByteArray {
        val vbs = binds.fold(ByteArray(0)) { acc, b -> acc + tlv(0x30, tlv(0x06, SnmpBer.encodeOid(b.oid)) + value(b.value)) }
        val pdu = tlv(0xA2, int(id.toLong()) + int(errorStatus.toLong()) + int(0) + tlv(0x30, vbs))
        return tlv(0x30, int(version.toLong()) + tlv(0x04, community.toByteArray()) + pdu)
    }
}

class SnmpClientTest {
    private fun str(s: String) = SnmpValue.OctetString(s.toByteArray())

    @Test
    fun `get del grupo system con valores tipados`() {
        val transport = SnmpTransport { request, _, accept ->
            val req = SnmpBer.decode(request)
            assertEquals(SnmpBer.GET, req.pduType)
            assertEquals("public", req.community)
            // Primero llega basura y una respuesta con otro requestId: deben ignorarse.
            assertFalse(accept(byteArrayOf(1, 2, 3)))
            assertFalse(accept(Agent.encode(1, "public", req.requestId + 1, emptyList())))
            val resp = Agent.response(
                request,
                listOf(
                    VarBind("1.3.6.1.2.1.1.1.0", str("Linux router 4.4")),
                    VarBind("1.3.6.1.2.1.1.2.0", SnmpValue.ObjectId("1.3.6.1.4.1.8072.3.2.10")),
                    VarBind("1.3.6.1.2.1.1.3.0", SnmpValue.TimeTicks(9_000_000)),
                ),
            )
            resp.takeIf(accept)
        }
        val client = SnmpClient(LAN_HOST, transport = transport)
        val values = client.get(SnmpMib.SYSTEM_OIDS.take(3))
        assertEquals("Linux router 4.4", values[0].value.display())
        assertEquals("1.3.6.1.4.1.8072.3.2.10", values[1].value.display())
        assertEquals("1d 01:00:00", values[2].value.display())
        assertEquals("sysUpTime.0", SnmpMib.name(values[2].oid))
    }

    @Test
    fun `walk con getbulk se detiene al salir del subarbol`() {
        val table = (1..60).map { VarBind("1.3.6.1.2.1.2.2.1.2.$it", str("eth$it")) } + VarBind("1.3.6.1.2.1.2.2.1.3.1", SnmpValue.Integer(6))
        val transport = SnmpTransport { request, _, accept ->
            val req = SnmpBer.decode(request)
            assertEquals(SnmpBer.GET_BULK, req.pduType)
            val from = req.varBinds.single().oid
            val start = table.indexOfFirst { compareOid(it.oid, from) > 0 }
            Agent.response(request, table.drop(start).take(25)).takeIf(accept)
        }
        val result = SnmpClient(LAN_HOST, transport = transport).walk("1.3.6.1.2.1.2.2.1.2")
        assertEquals(60, result.values.size)
        assertFalse(result.truncated)
        assertEquals("ifDescr.60", SnmpMib.name(result.values.last().oid))
    }

    @Test
    fun `walk v1 con getnext, limite y oids que no avanzan`() {
        var n = 0
        val transport = SnmpTransport { request, _, accept ->
            n++
            Agent.response(request, listOf(VarBind("1.3.6.1.2.1.1.$n.0", SnmpValue.Integer(n.toLong())))).takeIf(accept)
        }
        val result = SnmpClient(LAN_HOST, version = SnmpBer.VERSION_1, transport = transport).walk("1.3.6.1.2.1.1", max = 3)
        assertEquals(3, result.values.size)
        assertTrue(result.truncated)

        val looping = SnmpTransport { request, _, accept ->
            Agent.response(request, listOf(VarBind("1.3.6.1.2.1.1.1.0", str("x")))).takeIf(accept)
        }
        assertThrows<ProtocolException> { SnmpClient(LAN_HOST, transport = looping).walk("1.3.6.1.2.1.1") }
    }

    @Test
    fun `sin respuesta y error del agente`() {
        assertThrows<SnmpTimeoutException> { SnmpClient(LAN_HOST, transport = { _, _, _ -> null }).get(listOf("1.3.6.1.2.1.1.1.0")) }
        val error = SnmpTransport { request, _, accept -> Agent.response(request, emptyList(), errorStatus = 16).takeIf(accept) }
        assertEquals(16, assertThrows<SnmpErrorException> { SnmpClient(LAN_HOST, transport = error).get(listOf("1.3.6.1.2.1.1.1.0")) }.status)
    }

    @Test
    fun `oids grandes, counter64, mac e ip`() {
        val oid = "1.3.6.1.4.1.4294967295.0"
        assertEquals(oid, SnmpBer.decodeOid(SnmpBer.encodeOid(oid)))
        assertEquals("2.999.3", SnmpBer.decodeOid(SnmpBer.encodeOid("2.999.3")))
        assertThrows<IllegalArgumentException> { SnmpBer.parseOid("1.3.x") }
        val msg = SnmpBer.decode(
            Agent.encode(
                1, "public", 7,
                listOf(
                    VarBind("1.3.6.1.2.1.31.1.1.1.6.1", SnmpValue.Counter64(BigInteger("18446744073709551615"))),
                    VarBind("1.3.6.1.2.1.2.2.1.6.1", SnmpValue.OctetString(byteArrayOf(0, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e))),
                    VarBind("1.3.6.1.2.1.4.20.1.1.1", SnmpValue.IpAddress("192.168.1.1")),
                    VarBind("1.3.6.1.2.1.4.20.1.1.2", SnmpValue.EndOfMibView),
                ),
            ),
        )
        assertEquals("18446744073709551615", msg.varBinds[0].value.display())
        assertEquals("00:1a:2b:3c:4d:5e", msg.varBinds[1].value.display())
        assertEquals("192.168.1.1", msg.varBinds[2].value.display())
        assertTrue(msg.varBinds[3].value.isException)
    }

    @Test
    fun `solo peticiones de lectura`() {
        assertThrows<IllegalArgumentException> { SnmpBer.encodeRequest(1, "public", 0xA3, 1, listOf("1.3.6.1")) }
        assertThrows<IllegalArgumentException> { SnmpBer.encodeRequest(0, "public", SnmpBer.GET_BULK, 1, listOf("1.3.6.1")) }
    }

    private fun compareOid(a: String, b: String): Int {
        val x = a.split('.').map { it.toLong() }
        val y = b.split('.').map { it.toLong() }
        for (i in 0 until minOf(x.size, y.size)) if (x[i] != y[i]) return x[i].compareTo(y[i])
        return x.size.compareTo(y.size)
    }
}
