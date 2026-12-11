// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery.codec

/** Resultado de una consulta NetBIOS Node Status (RFC 1002 §4.2.18). */
data class NbnsNodeStatus(
    val transactionId: Int,
    val workstation: String?,
    val group: String?,
    /** MAC del adaptador si el equipo la informa (Windows sí; Samba suele dar ceros). */
    val mac: String?,
)

object NbnsCodec {
    private const val TYPE_NBSTAT = 0x21
    private const val CLASS_IN = 0x01
    private const val SUFFIX_WORKSTATION = 0x00
    private const val GROUP_FLAG = 0x8000
    private const val MAX_NAMES = 64

    /** Petición de estado de nodo para el nombre comodín `*`. */
    fun encodeNodeStatusRequest(transactionId: Int): ByteArray {
        val name = ByteArray(16).also { it[0] = '*'.code.toByte() }
        val encoded = ByteArray(32)
        name.forEachIndexed { i, b ->
            val v = b.toInt() and 0xFF
            encoded[i * 2] = ('A'.code + (v ushr 4)).toByte()
            encoded[i * 2 + 1] = ('A'.code + (v and 0x0F)).toByte()
        }
        return byteArrayOf(
            (transactionId ushr 8).toByte(), transactionId.toByte(),
            0x00, 0x00, // flags: consulta
            0x00, 0x01, // QDCOUNT
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20,
        ) + encoded + byteArrayOf(0x00, 0x00, TYPE_NBSTAT.toByte(), 0x00, CLASS_IN.toByte())
    }

    fun decodeNodeStatus(buf: ByteArray, length: Int = buf.size): NbnsNodeStatus {
        val r = ByteReader(buf, 0, length)
        val id = r.u16()
        val flags = r.u16()
        if (flags and 0x8000 == 0) throw MalformedPacketException("No es una respuesta")
        val qd = r.u16()
        val an = r.u16()
        r.skip(4)
        repeat(qd) { skipName(r); r.skip(4) }
        if (an < 1) throw MalformedPacketException("Respuesta sin registros")

        skipName(r)
        val type = r.u16()
        r.skip(2 + 4) // clase + TTL
        val rdLength = r.u16()
        if (type != TYPE_NBSTAT) throw MalformedPacketException("Tipo inesperado $type")
        val rdEnd = r.pos + rdLength
        if (rdEnd > r.end) throw MalformedPacketException("RDATA truncado")

        val count = r.u8()
        if (count > MAX_NAMES) throw MalformedPacketException("Demasiados nombres")
        var workstation: String? = null
        var group: String? = null
        repeat(count) {
            val raw = r.bytes(15)
            val suffix = r.u8()
            val nameFlags = r.u16()
            val name = raw.toString(Charsets.ISO_8859_1).trimEnd(' ', '\u0000')
            if (suffix == SUFFIX_WORKSTATION && name.isNotBlank() && !name.startsWith("\u0001")) {
                if (nameFlags and GROUP_FLAG != 0) {
                    if (group == null) group = name
                } else if (workstation == null) {
                    workstation = name
                }
            }
        }
        val mac = if (rdEnd - r.pos >= 6) {
            r.bytes(6).takeUnless { bytes -> bytes.all { it.toInt() == 0 } }
                ?.joinToString(":") { "%02x".format(it.toInt() and 0xFF) }
        } else {
            null
        }
        return NbnsNodeStatus(id, workstation, group, mac)
    }

    private fun skipName(r: ByteReader) {
        val first = r.u8()
        when {
            first and 0xC0 == 0xC0 -> r.skip(1)
            else -> {
                r.skip(first)
                // Nombres NetBIOS: una sola etiqueta seguida (opcionalmente) de ámbito; se salta hasta el 0.
                while (true) {
                    val len = r.u8()
                    if (len == 0) break
                    if (len and 0xC0 == 0xC0) { r.skip(1); break }
                    r.skip(len)
                }
            }
        }
    }
}
