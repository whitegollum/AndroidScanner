// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.smb

import com.wgnetaudit.interact.ProtocolException
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Un recurso compartido según `NetrShareEnum` nivel 1 (MS-SRVS §2.2.4.23). */
data class SmbShare(val name: String, val type: Type, val remark: String?) {
    enum class Type { DISK, PRINTER, DEVICE, IPC, OTHER }

    /** Recurso oculto o administrativo (`C$`, `ADMIN$`…). */
    val hidden: Boolean get() = name.endsWith("$")
}

/** Tubería con nombre ya abierta: `transact` envía y recibe el primer fragmento; `read` lee los siguientes. */
interface RpcPipe {
    fun transact(request: ByteArray): ByteArray

    fun read(): ByteArray
}

/**
 * DCE/RPC mínimo (C706, MS-RPCE) para `srvsvc.NetrShareEnum`: BIND y una petición, con codificación NDR 2.0
 * little-endian. Todo lo recibido se trata como hostil: cada cuenta y longitud se acota.
 */
object SrvsvcRpc {
    private const val PTYPE_REQUEST = 0
    private const val PTYPE_RESPONSE = 2
    private const val PTYPE_FAULT = 3
    private const val PTYPE_BIND = 11
    private const val PTYPE_BIND_ACK = 12
    private const val FLAG_FIRST = 0x01
    private const val FLAG_LAST = 0x02
    private const val OPNUM_NETR_SHARE_ENUM = 15
    private const val MAX_FRAG = 4280
    private const val MAX_RESPONSE = 1_048_576
    private const val MAX_FRAGMENTS = 512
    const val MAX_SHARES = 256
    private const val MAX_STRING = 1024

    /** srvsvc 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0. */
    private val SRVSVC = uuid("4b324fc8-1670-01d3-1278-5a47bf6ee188")
    /** NDR 8a885d04-1ceb-11c9-9fe8-08002b104860 v2. */
    private val NDR = uuid("8a885d04-1ceb-11c9-9fe8-08002b104860")

    fun enumerateShares(pipe: RpcPipe, serverName: String): List<SmbShare> {
        val ack = pipe.transact(bind(1))
        checkBindAck(ack)
        val stub = collect(pipe, pipe.transact(request(2, OPNUM_NETR_SHARE_ENUM, shareEnumStub(serverName))))
        return parseShareEnum(stub)
    }

    internal fun bind(callId: Int): ByteArray {
        val body = Le().apply {
            u16(MAX_FRAG); u16(MAX_FRAG); u32(0)
            u8(1); u8(0); u16(0) // un contexto
            u16(0); u8(1); u8(0) // id 0, una sintaxis de transferencia
            bytes(SRVSVC); u16(3); u16(0)
            bytes(NDR); u32(2)
        }.toByteArray()
        return header(PTYPE_BIND, callId, body)
    }

    internal fun request(callId: Int, opnum: Int, stub: ByteArray): ByteArray {
        val body = Le().apply {
            u32(stub.size); u16(0); u16(opnum)
            bytes(stub)
        }.toByteArray()
        return header(PTYPE_REQUEST, callId, body)
    }

    /** `NetrShareEnum(ServerName, InfoStruct{Level 1, contenedor vacío}, MAX, ResumeHandle=0)`. */
    internal fun shareEnumStub(serverName: String): ByteArray = Le().apply {
        u32(0x00020000) // ServerName: puntero único
        ndrString(serverName)
        u32(1) // Level
        u32(1) // discriminante de la unión
        u32(0x00020004) // puntero a SHARE_INFO_1_CONTAINER
        u32(0) // EntriesRead
        u32(0) // Buffer nulo
        u32(-1) // PreferedMaximumLength
        u32(0x00020008) // ResumeHandle: puntero único
        u32(0)
    }.toByteArray()

    private fun header(ptype: Int, callId: Int, body: ByteArray): ByteArray = Le().apply {
        u8(5); u8(0); u8(ptype); u8(FLAG_FIRST or FLAG_LAST)
        bytes(byteArrayOf(0x10, 0, 0, 0)) // little-endian, ASCII, IEEE
        u16(16 + body.size); u16(0); u32(callId)
        bytes(body)
    }.toByteArray()

    private fun checkBindAck(pdu: ByteArray) {
        val r = Reader(pdu)
        val ptype = r.headerType()
        if (ptype != PTYPE_BIND_ACK) throw ProtocolException("El servidor rechazó el enlace con srvsvc")
        r.pos = 16
        r.u16(); r.u16(); r.u32()
        val secondary = r.u16()
        r.skip(secondary)
        r.align(4)
        val results = r.u8()
        r.skip(3)
        if (results < 1 || r.u16() != 0) throw ProtocolException("El servidor no acepta la sintaxis NDR")
    }

    /** Junta el stub de una respuesta que puede venir en varios fragmentos. */
    internal fun collect(pipe: RpcPipe, first: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var pdu = first
        var count = 0
        while (true) {
            val r = Reader(pdu)
            when (r.headerType()) {
                PTYPE_RESPONSE -> Unit
                PTYPE_FAULT -> throw ProtocolException("Error RPC del servidor")
                else -> throw ProtocolException("Respuesta RPC inesperada")
            }
            val flags = pdu[3].toInt() and 0xFF
            val fragLength = r.u16At(8)
            if (fragLength > pdu.size || fragLength < 24) throw ProtocolException("Fragmento RPC truncado")
            if (out.size() + fragLength > MAX_RESPONSE) throw ProtocolException("Respuesta RPC demasiado grande")
            out.write(pdu, 24, fragLength - 24)
            if (flags and FLAG_LAST != 0) return out.toByteArray()
            if (++count > MAX_FRAGMENTS) throw ProtocolException("Demasiados fragmentos RPC")
            pdu = pipe.read()
        }
    }

    internal fun parseShareEnum(stub: ByteArray): List<SmbShare> {
        val r = Reader(stub)
        val level = r.u32()
        r.u32() // discriminante
        if (level != 1) throw ProtocolException("Nivel de respuesta inesperado: $level")
        if (r.u32() == 0) return emptyList() // contenedor nulo
        val read = r.u32()
        if (r.u32() == 0) return emptyList() // sin buffer
        val max = r.u32()
        if (read < 0 || read > MAX_SHARES || max < read) throw ProtocolException("Demasiados recursos: $read")
        data class Raw(val namePtr: Int, val type: Int, val remarkPtr: Int)
        val raw = List(read) { Raw(r.u32(), r.u32(), r.u32()) }
        return raw.map { e ->
            val name = if (e.namePtr != 0) r.ndrString() else ""
            val remark = if (e.remarkPtr != 0) r.ndrString() else null
            SmbShare(name, typeOf(e.type), remark?.ifBlank { null })
        }.filter { it.name.isNotEmpty() }
    }

    private fun typeOf(raw: Int) = when (raw and 0x0FFFFFFF) {
        0 -> SmbShare.Type.DISK
        1 -> SmbShare.Type.PRINTER
        2 -> SmbShare.Type.DEVICE
        3 -> SmbShare.Type.IPC
        else -> SmbShare.Type.OTHER
    }

    private fun uuid(text: String): ByteArray {
        val hex = text.replace("-", "")
        val b = ByteArray(16) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        // Los tres primeros campos van en little-endian.
        return byteArrayOf(b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]) + b.copyOfRange(8, 16)
    }

    /** Escritura little-endian con cadenas NDR (conformant varying, UTF-16LE con terminador). */
    private class Le : ByteArrayOutputStream() {
        fun u8(v: Int) = write(v and 0xFF)
        fun u16(v: Int) { u8(v); u8(v ushr 8) }
        fun u32(v: Int) { u16(v and 0xFFFF); u16(v ushr 16) }
        fun bytes(b: ByteArray) = write(b, 0, b.size)
        fun ndrString(value: String) {
            val chars = value.length + 1
            u32(chars); u32(0); u32(chars)
            bytes((value + "\u0000").toByteArray(Charsets.UTF_16LE))
            while (size() % 4 != 0) u8(0)
        }
    }

    private class Reader(private val buf: ByteArray) {
        var pos = 0
        private val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)

        fun need(n: Int) {
            if (n < 0 || pos + n > buf.size) throw ProtocolException("Respuesta RPC truncada")
        }

        fun headerType(): Int {
            if (buf.size < 16 || buf[0].toInt() != 5) throw ProtocolException("No es una respuesta DCE/RPC")
            if (buf[4].toInt() and 0x10 == 0) throw ProtocolException("Solo se admite NDR little-endian")
            return buf[2].toInt() and 0xFF
        }

        fun u16At(at: Int): Int {
            if (at + 2 > buf.size) throw ProtocolException("Respuesta RPC truncada")
            return bb.getShort(at).toInt() and 0xFFFF
        }

        fun u8(): Int { need(1); return buf[pos++].toInt() and 0xFF }
        fun u16(): Int { need(2); return (bb.getShort(pos).toInt() and 0xFFFF).also { pos += 2 } }
        fun u32(): Int { need(4); return bb.getInt(pos).also { pos += 4 } }
        fun skip(n: Int) { need(n); pos += n }
        /** Salta el relleno hasta múltiplo de [n]; al final del buffer no exige el relleno. */
        fun align(n: Int) { pos = minOf((pos + n - 1) / n * n, buf.size) }

        fun ndrString(): String {
            align(4)
            val max = u32()
            val offset = u32()
            val actual = u32()
            if (max < 0 || actual < 0 || offset != 0 || actual > max || actual > MAX_STRING) throw ProtocolException("Cadena RPC no válida")
            need(actual * 2)
            val text = String(buf, pos, actual * 2, Charsets.UTF_16LE).trimEnd('\u0000')
            pos += actual * 2
            align(4)
            return text
        }
    }
}
