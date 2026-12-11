// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.hierynomus.mssmb2.SMB2Dialect
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.interact.smb.RpcPipe
import com.wgnetaudit.interact.smb.SmbBrowser
import com.wgnetaudit.interact.smb.SmbShare
import com.wgnetaudit.interact.smb.SrvsvcRpc
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.random.Random

/** Construye PDUs DCE/RPC de respuesta como lo haría un servidor Windows o Samba. */
private class Pdu : ByteArrayOutputStream() {
    fun u8(v: Int) = write(v and 0xFF)
    fun u16(v: Int) { u8(v); u8(v ushr 8) }
    fun u32(v: Int) { u16(v and 0xFFFF); u16(v ushr 16) }
    fun str(s: String) {
        val n = s.length + 1
        u32(n); u32(0); u32(n)
        val b = (s + "\u0000").toByteArray(Charsets.UTF_16LE)
        write(b, 0, b.size)
        while (size() % 4 != 0) u8(0)
    }

    companion object {
        fun wrap(ptype: Int, flags: Int, body: ByteArray, response: Boolean = true): ByteArray {
            val prefix = if (response) 8 else 0
            val total = 16 + prefix + body.size
            return Pdu().apply {
                u8(5); u8(0); u8(ptype); u8(flags); u8(0x10); u8(0); u8(0); u8(0)
                u16(total); u16(0); u32(2)
                if (response) { u32(body.size); u16(0); u8(0); u8(0) }
                write(body, 0, body.size)
            }.toByteArray()
        }

        fun bindAck(accept: Boolean): ByteArray {
            val body = Pdu().apply {
                u16(4280); u16(4280); u32(0x1234)
                u16(4); write("\\PIPE\\srvsvc".toByteArray(), 0, 4) // dirección secundaria (truncada a 4)
                u16(0) // relleno hasta múltiplo de 4
                u8(1); u8(0); u8(0); u8(0)
                u16(if (accept) 0 else 2); u16(0)
                repeat(20) { u8(0) }
            }.toByteArray()
            return wrap(12, 3, body, response = false)
        }

        fun shareEnumStub(shares: List<Triple<String, Int, String?>>): ByteArray = Pdu().apply {
            u32(1); u32(1); u32(0x20000) // nivel, unión, contenedor
            u32(shares.size); u32(0x20004); u32(shares.size)
            shares.forEachIndexed { i, (_, type, remark) -> u32(0x20008 + i * 8); u32(type); u32(if (remark != null) 0x2000C + i * 8 else 0) }
            shares.forEach { (name, _, remark) -> str(name); remark?.let { str(it) } }
            u32(shares.size); u32(0); u32(0) // total, resume nulo, WERROR
        }.toByteArray()
    }
}

class SrvsvcRpcTest {
    private val sample = listOf(
        Triple("ADMIN$", 0x80000000.toInt(), "Remote Admin"),
        Triple("IPC$", 0x80000003.toInt(), "Remote IPC"),
        Triple("Fotos", 0, "Fotos de la familia"),
        Triple("HP-Oficina", 1, null),
    )

    private class ScriptedPipe(private val replies: ArrayDeque<ByteArray>) : RpcPipe {
        val requests = mutableListOf<ByteArray>()
        override fun transact(request: ByteArray): ByteArray { requests += request; return replies.removeFirst() }
        override fun read(): ByteArray = replies.removeFirst()
    }

    @Test
    fun `enlace con srvsvc y lista de recursos`() {
        val pipe = ScriptedPipe(ArrayDeque(listOf(Pdu.bindAck(true), Pdu.wrap(2, 3, Pdu.shareEnumStub(sample)))))
        val shares = SrvsvcRpc.enumerateShares(pipe, "\\\\192.168.1.10")
        assertEquals(listOf("ADMIN$", "IPC$", "Fotos", "HP-Oficina"), shares.map { it.name })
        assertEquals(listOf(SmbShare.Type.DISK, SmbShare.Type.IPC, SmbShare.Type.DISK, SmbShare.Type.PRINTER), shares.map { it.type })
        assertTrue(shares[0].hidden)
        assertEquals("Fotos de la familia", shares[2].remark)
        assertEquals(null, shares[3].remark)

        val bind = pipe.requests[0]
        assertEquals(11, bind[2].toInt())
        assertEquals(bind.size, ByteBuffer.wrap(bind).order(ByteOrder.LITTLE_ENDIAN).getShort(8).toInt())
        val request = pipe.requests[1]
        assertEquals(0, request[2].toInt())
        assertEquals(15, ByteBuffer.wrap(request).order(ByteOrder.LITTLE_ENDIAN).getShort(22).toInt()) // opnum
        assertTrue(String(request, Charsets.UTF_16LE).contains("192.168.1.10") || String(request.copyOfRange(1, request.size), Charsets.UTF_16LE).contains("192.168.1.10"))
    }

    @Test
    fun `respuesta en varios fragmentos, rechazo del enlace y fallo rpc`() {
        val stub = Pdu.shareEnumStub(sample)
        val half = stub.size / 2
        val parts = ArrayDeque(listOf(Pdu.bindAck(true), Pdu.wrap(2, 1, stub.copyOfRange(0, half)), Pdu.wrap(2, 2, stub.copyOfRange(half, stub.size))))
        assertEquals(4, SrvsvcRpc.enumerateShares(ScriptedPipe(parts), "\\\\h").size)

        assertThrows<ProtocolException> { SrvsvcRpc.enumerateShares(ScriptedPipe(ArrayDeque(listOf(Pdu.bindAck(false)))), "\\\\h") }
        val fault = ArrayDeque(listOf(Pdu.bindAck(true), Pdu.wrap(3, 3, ByteArray(8))))
        assertThrows<ProtocolException> { SrvsvcRpc.enumerateShares(ScriptedPipe(fault), "\\\\h") }
    }

    @Test
    fun `datos rotos no tumban el parser`() {
        val random = Random(23)
        val good = Pdu.shareEnumStub(sample)
        repeat(3_000) {
            val data = if (it % 2 == 0) random.nextBytes(random.nextInt(0, 200)) else good.copyOf().also { b -> repeat(4) { b[random.nextInt(b.size)] = random.nextInt().toByte() } }
            try {
                SrvsvcRpc.parseShareEnum(data)
            } catch (_: ProtocolException) {
                // esperado
            }
        }
        val tooMany = Pdu().apply { u32(1); u32(1); u32(0x20000); u32(100_000); u32(0x20004); u32(100_000) }.toByteArray()
        assertThrows<ProtocolException> { SrvsvcRpc.parseShareEnum(tooMany) }
    }
}

class SmbBrowserTest {
    @Test
    fun `rutas, dialectos, destino y puerto en la ficha`() {
        assertEquals("fotos\\2024\\a.jpg", SmbBrowser.smbPath("/fotos//2024/./a.jpg"))
        assertEquals("", SmbBrowser.smbPath(""))
        assertThrows<IllegalArgumentException> { SmbBrowser.smbPath("fotos/../../etc") }
        assertEquals("SMB 3.1.1", SmbBrowser.dialectName(SMB2Dialect.SMB_3_1_1))
        assertThrows<IllegalArgumentException> { SmbBrowser(Ipv4Address.parse("8.8.8.8")) }

        fun port(n: Int, hint: String?) = PortObservation(n, Protocol.TCP, PortState.OPEN, serviceHint = hint)
        assertEquals(listOf(InteractionKind.SMB), InteractiveServices.forPort(LAN_HOST, port(445, "microsoft-ds")).map { it.kind })
        assertEquals(listOf(InteractionKind.SMB), InteractiveServices.forPort(LAN_HOST, port(445, null)).map { it.kind })
        assertEquals(listOf(InteractionKind.TCP), InteractiveServices.forPort(LAN_HOST, port(139, "netbios-ssn")).map { it.kind })
    }
}
