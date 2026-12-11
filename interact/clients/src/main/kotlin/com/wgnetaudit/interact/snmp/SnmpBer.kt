// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.snmp

import com.wgnetaudit.interact.ProtocolException
import java.io.ByteArrayOutputStream
import java.math.BigInteger

/** Valor de un varbind SNMP. */
sealed interface SnmpValue {
    data class Integer(val value: Long) : SnmpValue
    data class OctetString(val bytes: ByteArray) : SnmpValue {
        override fun equals(other: Any?) = other is OctetString && other.bytes.contentEquals(bytes)
        override fun hashCode() = bytes.contentHashCode()
    }
    data class ObjectId(val oid: String) : SnmpValue
    data class IpAddress(val address: String) : SnmpValue
    data class Counter32(val value: Long) : SnmpValue
    data class Gauge32(val value: Long) : SnmpValue
    data class TimeTicks(val hundredths: Long) : SnmpValue
    data class Counter64(val value: BigInteger) : SnmpValue
    data class Opaque(val bytes: ByteArray) : SnmpValue {
        override fun equals(other: Any?) = other is Opaque && other.bytes.contentEquals(bytes)
        override fun hashCode() = bytes.contentHashCode()
    }
    data object Null : SnmpValue
    data object NoSuchObject : SnmpValue
    data object NoSuchInstance : SnmpValue
    data object EndOfMibView : SnmpValue
    data class Unknown(val tag: Int) : SnmpValue

    /** Representación legible: texto si es imprimible, si no hexadecimal. */
    fun display(): String = when (this) {
        is Integer -> value.toString()
        is OctetString -> SnmpFormat.octets(bytes)
        is ObjectId -> oid
        is IpAddress -> address
        is Counter32 -> value.toString()
        is Gauge32 -> value.toString()
        is TimeTicks -> SnmpFormat.ticks(hundredths)
        is Counter64 -> value.toString()
        is Opaque -> SnmpFormat.hex(bytes)
        Null -> "null"
        NoSuchObject -> "noSuchObject"
        NoSuchInstance -> "noSuchInstance"
        EndOfMibView -> "endOfMibView"
        is Unknown -> "tag 0x%02x".format(tag)
    }

    val isException: Boolean get() = this == NoSuchObject || this == NoSuchInstance || this == EndOfMibView
}

data class VarBind(val oid: String, val value: SnmpValue)

data class SnmpMessage(
    val version: Int,
    val community: String,
    val pduType: Int,
    val requestId: Int,
    val errorStatus: Int,
    val errorIndex: Int,
    val varBinds: List<VarBind>,
)

/** Códec BER de mensajes SNMPv1/v2c (RFC 1157, RFC 3416). Todo lo recibido se trata como hostil. */
object SnmpBer {
    const val VERSION_1 = 0
    const val VERSION_2C = 1

    const val GET = 0xA0
    const val GET_NEXT = 0xA1
    const val RESPONSE = 0xA2
    const val GET_BULK = 0xA5

    private const val INTEGER = 0x02
    private const val OCTET_STRING = 0x04
    private const val NULL = 0x05
    private const val OID = 0x06
    private const val SEQUENCE = 0x30
    private const val IP_ADDRESS = 0x40
    private const val COUNTER32 = 0x41
    private const val GAUGE32 = 0x42
    private const val TIME_TICKS = 0x43
    private const val OPAQUE = 0x44
    private const val COUNTER64 = 0x46
    private const val NO_SUCH_OBJECT = 0x80
    private const val NO_SUCH_INSTANCE = 0x81
    private const val END_OF_MIB_VIEW = 0x82
    private const val MAX_VARBINDS = 500
    private const val MAX_ARCS = 128
    private const val MAX_VALUE = 4096

    /**
     * Petición de lectura. En `GETBULK` los campos de error llevan `non-repeaters` y `max-repetitions`.
     * No existe `SET`: el cliente es de solo lectura (FR-INT-05).
     */
    fun encodeRequest(
        version: Int,
        community: String,
        pduType: Int,
        requestId: Int,
        oids: List<String>,
        nonRepeaters: Int = 0,
        maxRepetitions: Int = 0,
    ): ByteArray {
        require(pduType == GET || pduType == GET_NEXT || pduType == GET_BULK) { "Solo peticiones de lectura" }
        require(pduType != GET_BULK || version == VERSION_2C) { "GETBULK requiere SNMPv2c" }
        val varbinds = oids.fold(ByteArray(0)) { acc, oid ->
            acc + tlv(SEQUENCE, tlv(OID, encodeOid(oid)) + tlv(NULL, ByteArray(0)))
        }
        val (f1, f2) = if (pduType == GET_BULK) nonRepeaters to maxRepetitions else 0 to 0
        val pdu = tlv(pduType, integer(requestId.toLong()) + integer(f1.toLong()) + integer(f2.toLong()) + tlv(SEQUENCE, varbinds))
        return tlv(SEQUENCE, integer(version.toLong()) + tlv(OCTET_STRING, community.toByteArray(Charsets.UTF_8)) + pdu)
    }

    fun decode(buf: ByteArray, length: Int = buf.size): SnmpMessage {
        val r = Reader(buf, 0, length)
        val message = r.enter(SEQUENCE)
        val version = message.readInteger().toInt()
        val community = message.read(OCTET_STRING).toString(Charsets.UTF_8)
        val (pduType, pdu) = message.enterAny()
        val requestId = pdu.readInteger().toInt()
        val errorStatus = pdu.readInteger().toInt()
        val errorIndex = pdu.readInteger().toInt()
        val list = pdu.enter(SEQUENCE)
        val varBinds = mutableListOf<VarBind>()
        while (list.hasMore()) {
            if (varBinds.size >= MAX_VARBINDS) throw ProtocolException("Demasiados valores")
            val vb = list.enter(SEQUENCE)
            val oid = decodeOid(vb.read(OID))
            val (tag, bytes) = vb.readAny()
            varBinds += VarBind(oid, value(tag, bytes))
        }
        return SnmpMessage(version, community, pduType, requestId, errorStatus, errorIndex, varBinds)
    }

    private fun value(tag: Int, b: ByteArray): SnmpValue = when (tag) {
        INTEGER -> SnmpValue.Integer(signed(b))
        OCTET_STRING -> SnmpValue.OctetString(b.copyOf(minOf(b.size, MAX_VALUE)))
        NULL -> SnmpValue.Null
        OID -> SnmpValue.ObjectId(decodeOid(b))
        IP_ADDRESS -> if (b.size == 4) SnmpValue.IpAddress(b.joinToString(".") { (it.toInt() and 0xFF).toString() }) else SnmpValue.Opaque(b)
        COUNTER32 -> SnmpValue.Counter32(unsigned(b).toLong())
        GAUGE32 -> SnmpValue.Gauge32(unsigned(b).toLong())
        TIME_TICKS -> SnmpValue.TimeTicks(unsigned(b).toLong())
        OPAQUE -> SnmpValue.Opaque(b.copyOf(minOf(b.size, MAX_VALUE)))
        COUNTER64 -> SnmpValue.Counter64(unsigned(b))
        NO_SUCH_OBJECT -> SnmpValue.NoSuchObject
        NO_SUCH_INSTANCE -> SnmpValue.NoSuchInstance
        END_OF_MIB_VIEW -> SnmpValue.EndOfMibView
        else -> SnmpValue.Unknown(tag)
    }

    private fun signed(b: ByteArray): Long {
        if (b.isEmpty() || b.size > 8) throw ProtocolException("Entero no válido")
        var v = b[0].toLong() // con signo
        for (i in 1 until b.size) v = (v shl 8) or (b[i].toLong() and 0xFF)
        return v
    }

    private fun unsigned(b: ByteArray): BigInteger {
        if (b.isEmpty() || b.size > 9) throw ProtocolException("Entero no válido")
        return BigInteger(1, b)
    }

    internal fun encodeOid(oid: String): ByteArray {
        val arcs = parseOid(oid)
        val out = ByteArrayOutputStream()
        writeArc(out, arcs[0] * 40 + arcs[1])
        for (arc in arcs.drop(2)) writeArc(out, arc)
        return out.toByteArray()
    }

    /** Valida y descompone un OID en texto ("1.3.6.1…", con o sin punto inicial). */
    fun parseOid(oid: String): List<Long> {
        val arcs = oid.trim().removePrefix(".").split('.').map {
            it.toLongOrNull()?.takeIf { v -> v in 0..0xFFFF_FFFFL } ?: throw IllegalArgumentException("OID no válido: $oid")
        }
        require(arcs.size in 2..MAX_ARCS && arcs[0] <= 2 && (arcs[0] == 2L || arcs[1] < 40)) { "OID no válido: $oid" }
        return arcs
    }

    private fun writeArc(out: ByteArrayOutputStream, arc: Long) {
        val chunks = mutableListOf<Int>()
        var v = arc
        do {
            chunks.add(0, (v and 0x7F).toInt())
            v = v ushr 7
        } while (v > 0)
        chunks.forEachIndexed { i, c -> out.write(if (i < chunks.size - 1) c or 0x80 else c) }
    }

    internal fun decodeOid(b: ByteArray): String {
        if (b.isEmpty()) throw ProtocolException("OID vacío")
        val arcs = mutableListOf<Long>()
        var v = 0L
        var bytesInArc = 0
        for (byte in b) {
            val x = byte.toInt() and 0xFF
            v = (v shl 7) or (x and 0x7F).toLong()
            if (++bytesInArc > 5) throw ProtocolException("Arco de OID demasiado largo")
            if (x and 0x80 == 0) {
                if (arcs.isEmpty()) {
                    val first = if (v < 80) v / 40 else 2
                    arcs += first
                    arcs += v - first * 40
                } else {
                    arcs += v
                }
                if (arcs.size > MAX_ARCS) throw ProtocolException("OID demasiado largo")
                v = 0
                bytesInArc = 0
            }
        }
        if (bytesInArc != 0) throw ProtocolException("OID truncado")
        return arcs.joinToString(".")
    }

    private fun integer(value: Long): ByteArray {
        var bytes = ByteArray(8) { i -> (value ushr (56 - 8 * i)).toByte() }
        while (bytes.size > 1 && ((bytes[0].toInt() == 0 && bytes[1] >= 0) || (bytes[0].toInt() == -1 && bytes[1] < 0))) {
            bytes = bytes.copyOfRange(1, bytes.size)
        }
        return tlv(INTEGER, bytes)
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + length(content.size) + content

    private fun length(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n ushr 8).toByte(), n.toByte())
    }

    private class Reader(private val buf: ByteArray, private var pos: Int, private val end: Int) {
        fun hasMore() = pos < end

        fun enter(tag: Int): Reader {
            val (t, r) = enterAny()
            if (t != tag) throw ProtocolException("Etiqueta inesperada %02x".format(t))
            return r
        }

        fun enterAny(): Pair<Int, Reader> {
            val (t, start, len) = header()
            pos = start + len
            return t to Reader(buf, start, start + len)
        }

        fun readInteger(): Long = signed(read(INTEGER))

        fun read(tag: Int): ByteArray {
            val (t, bytes) = readAny()
            if (t != tag) throw ProtocolException("Etiqueta inesperada %02x".format(t))
            return bytes
        }

        fun readAny(): Pair<Int, ByteArray> {
            val (t, start, len) = header()
            pos = start + len
            return t to buf.copyOfRange(start, start + len)
        }

        private fun header(): Triple<Int, Int, Int> {
            if (pos + 2 > end) throw ProtocolException("Paquete truncado")
            val tag = buf[pos].toInt() and 0xFF
            var p = pos + 1
            val first = buf[p++].toInt() and 0xFF
            val len = if (first < 0x80) {
                first
            } else {
                val count = first and 0x7F
                if (count == 0 || count > 3 || p + count > end) throw ProtocolException("Longitud no válida")
                var l = 0
                repeat(count) { l = (l shl 8) or (buf[p++].toInt() and 0xFF) }
                l
            }
            if (len < 0 || len > end - p) throw ProtocolException("Contenido truncado")
            return Triple(tag, p, len)
        }
    }
}

/** Formatos legibles de valores SNMP. */
object SnmpFormat {
    fun octets(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val text = runCatching {
            Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        }.getOrNull()
        val printable = text != null && text.all { it == '\n' || it == '\r' || it == '\t' || !it.isISOControl() }
        if (printable) return text!!.trimEnd('\u0000').trim()
        // Las MAC (ifPhysAddress) son 6 bytes no imprimibles.
        return if (bytes.size == 6) bytes.joinToString(":") { "%02x".format(it) } else hex(bytes)
    }

    fun hex(bytes: ByteArray): String = bytes.take(256).joinToString(" ") { "%02x".format(it) } + if (bytes.size > 256) " …" else ""

    fun ticks(hundredths: Long): String {
        val totalSeconds = hundredths / 100
        val days = totalSeconds / 86_400
        val h = (totalSeconds % 86_400) / 3600
        val m = (totalSeconds % 3600) / 60
        val s = totalSeconds % 60
        return (if (days > 0) "${days}d " else "") + "%02d:%02d:%02d".format(h, m, s)
    }
}
