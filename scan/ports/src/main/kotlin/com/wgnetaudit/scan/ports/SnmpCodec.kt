// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.ports

import java.io.ByteArrayOutputStream

/** Respuesta SNMP decodificada (solo lo necesario para FR-PORT-06). */
data class SnmpResponse(
    val version: Int,
    val community: String,
    val requestId: Int,
    val errorStatus: Int,
    /** Valor del primer varbind si es una cadena (p. ej. `sysDescr`). */
    val value: String?,
)

class SnmpFormatException(message: String) : Exception(message)

/**
 * Codificación BER mínima para un `GetRequest` SNMPv1/v2c de un único OID y su respuesta.
 * Solo lectura: no hay `SetRequest` (FR-PORT-06).
 */
object SnmpCodec {
    const val VERSION_1 = 0
    const val VERSION_2C = 1
    const val SYS_DESCR_OID = "1.3.6.1.2.1.1.1.0"

    private const val TAG_INTEGER = 0x02
    private const val TAG_OCTET_STRING = 0x04
    private const val TAG_NULL = 0x05
    private const val TAG_OID = 0x06
    private const val TAG_SEQUENCE = 0x30
    private const val TAG_GET_REQUEST = 0xA0
    private const val TAG_GET_RESPONSE = 0xA2
    private const val MAX_VALUE = 512

    fun encodeGetRequest(version: Int, community: String, requestId: Int, oid: String = SYS_DESCR_OID): ByteArray {
        val varbind = tlv(TAG_SEQUENCE, tlv(TAG_OID, encodeOid(oid)) + tlv(TAG_NULL, ByteArray(0)))
        val pdu = tlv(
            TAG_GET_REQUEST,
            integer(requestId) + integer(0) + integer(0) + tlv(TAG_SEQUENCE, varbind),
        )
        return tlv(TAG_SEQUENCE, integer(version) + tlv(TAG_OCTET_STRING, community.toByteArray(Charsets.US_ASCII)) + pdu)
    }

    fun decodeResponse(buf: ByteArray, length: Int = buf.size): SnmpResponse {
        val r = BerReader(buf, 0, length)
        val message = r.enter(TAG_SEQUENCE)
        val version = message.readInt()
        val community = message.readBytes(TAG_OCTET_STRING).toString(Charsets.ISO_8859_1)
        val pdu = message.enter(TAG_GET_RESPONSE)
        val requestId = pdu.readInt()
        val errorStatus = pdu.readInt()
        pdu.readInt() // error-index
        val varbinds = pdu.enter(TAG_SEQUENCE)
        val value = if (varbinds.hasMore()) {
            val varbind = varbinds.enter(TAG_SEQUENCE)
            varbind.skip() // OID
            varbind.readAny().let { (tag, bytes) ->
                if (tag == TAG_OCTET_STRING) bytes.toString(Charsets.UTF_8).filter { it >= ' ' || it == '\n' }.take(MAX_VALUE).trim() else null
            }
        } else {
            null
        }
        return SnmpResponse(version, community, requestId, errorStatus, value)
    }

    private fun integer(value: Int): ByteArray {
        var bytes = byteArrayOf((value ushr 24).toByte(), (value ushr 16).toByte(), (value ushr 8).toByte(), value.toByte())
        // Codificación mínima en complemento a dos.
        while (bytes.size > 1 && ((bytes[0].toInt() == 0 && bytes[1] >= 0) || (bytes[0].toInt() == -1 && bytes[1] < 0))) {
            bytes = bytes.copyOfRange(1, bytes.size)
        }
        return tlv(TAG_INTEGER, bytes)
    }

    internal fun encodeOid(oid: String): ByteArray {
        val arcs = oid.split('.').map { it.toLong() }
        require(arcs.size >= 2 && arcs[0] <= 2) { "OID no válido: $oid" }
        val out = ByteArrayOutputStream()
        out.write((arcs[0] * 40 + arcs[1]).toInt())
        for (arc in arcs.drop(2)) {
            val chunks = mutableListOf<Int>()
            var v = arc
            do {
                chunks.add(0, (v and 0x7F).toInt())
                v = v ushr 7
            } while (v > 0)
            chunks.forEachIndexed { i, c -> out.write(if (i < chunks.size - 1) c or 0x80 else c) }
        }
        return out.toByteArray()
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + length(content.size) + content

    private fun length(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n ushr 8).toByte(), n.toByte())
    }

    /** Lector BER con límites estrictos: todo paquete recibido se trata como hostil (NFR-07). */
    private class BerReader(private val buf: ByteArray, private var pos: Int, private val end: Int) {
        fun hasMore() = pos < end

        fun enter(tag: Int): BerReader {
            val (t, start, len) = header()
            if (t != tag) throw SnmpFormatException("Etiqueta inesperada ${"%02x".format(t)}")
            pos = start + len
            return BerReader(buf, start, start + len)
        }

        fun readInt(): Int {
            val bytes = readBytes(TAG_INTEGER)
            if (bytes.isEmpty() || bytes.size > 4) throw SnmpFormatException("Entero no válido")
            var v = bytes[0].toInt() // con signo
            for (i in 1 until bytes.size) v = (v shl 8) or (bytes[i].toInt() and 0xFF)
            return v
        }

        fun readBytes(tag: Int): ByteArray {
            val (t, bytes) = readAny()
            if (t != tag) throw SnmpFormatException("Etiqueta inesperada ${"%02x".format(t)}")
            return bytes
        }

        fun readAny(): Pair<Int, ByteArray> {
            val (t, start, len) = header()
            pos = start + len
            return t to buf.copyOfRange(start, start + len)
        }

        fun skip() {
            val (_, start, len) = header()
            pos = start + len
        }

        private fun header(): Triple<Int, Int, Int> {
            if (pos + 2 > end) throw SnmpFormatException("Paquete truncado")
            val tag = buf[pos].toInt() and 0xFF
            var p = pos + 1
            val first = buf[p++].toInt() and 0xFF
            val len = if (first < 0x80) {
                first
            } else {
                val count = first and 0x7F
                if (count == 0 || count > 2 || p + count > end) throw SnmpFormatException("Longitud no válida")
                var l = 0
                repeat(count) { l = (l shl 8) or (buf[p++].toInt() and 0xFF) }
                l
            }
            if (len < 0 || p + len > end) throw SnmpFormatException("Contenido truncado")
            return Triple(tag, p, len)
        }
    }
}
