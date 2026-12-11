// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery.codec

import com.wgnetaudit.core.common.net.Ipv4Address
import java.io.ByteArrayOutputStream

object DnsType {
    const val A = 1
    const val PTR = 12
    const val TXT = 16
    const val AAAA = 28
    const val SRV = 33
}

data class DnsQuestion(val name: String, val type: Int, val unicastResponse: Boolean = false, val qclass: Int = DnsClass.IN)

object DnsClass {
    const val IN = 1
    /** CHAOS: consultas de versión como `version.bind` (RFC 4892). */
    const val CH = 3
}

sealed interface DnsRData {
    data class A(val address: Ipv4Address) : DnsRData
    data class Ptr(val target: String) : DnsRData
    data class Srv(val priority: Int, val weight: Int, val port: Int, val target: String) : DnsRData
    data class Txt(val entries: List<String>) : DnsRData {
        /** Pares clave=valor de DNS-SD (RFC 6763 §6). Las claves sin valor se guardan con valor vacío. */
        fun keyValues(): Map<String, String> = entries.filter { it.isNotEmpty() }.associate {
            val eq = it.indexOf('=')
            if (eq < 0) it to "" else it.substring(0, eq) to it.substring(eq + 1)
        }
    }
    data class Aaaa(val address: ByteArray) : DnsRData {
        override fun equals(other: Any?) = other is Aaaa && address.contentEquals(other.address)
        override fun hashCode() = address.contentHashCode()
    }
    data class Unknown(val type: Int) : DnsRData
}

data class DnsRecord(val name: String, val type: Int, val ttl: Long, val data: DnsRData)

data class DnsMessage(
    val id: Int,
    val isResponse: Boolean,
    val rcode: Int,
    val questions: List<DnsQuestion>,
    val answers: List<DnsRecord>,
    val authorities: List<DnsRecord>,
    val additionals: List<DnsRecord>,
) {
    val allRecords: List<DnsRecord> get() = answers + authorities + additionals
}

/**
 * Codificador/decodificador DNS mínimo (RFC 1035) usado para mDNS (RFC 6762) y consultas PTR.
 * El decodificador soporta compresión de nombres con límite de saltos para evitar bucles.
 */
object DnsCodec {
    private const val MAX_NAME_LENGTH = 255
    private const val MAX_LABEL_LENGTH = 63
    private const val MAX_POINTER_JUMPS = 32
    private const val MAX_RECORDS = 256
    private const val UNICAST_RESPONSE_BIT = 0x8000

    fun encodeQuery(id: Int, questions: List<DnsQuestion>, recursionDesired: Boolean = false): ByteArray {
        require(questions.isNotEmpty()) { "Una consulta necesita al menos una pregunta" }
        val out = ByteArrayOutputStream(512)
        out.u16(id and 0xFFFF)
        out.u16(if (recursionDesired) 0x0100 else 0x0000)
        out.u16(questions.size)
        out.u16(0)
        out.u16(0)
        out.u16(0)
        for (q in questions) {
            out.writeName(q.name)
            out.u16(q.type)
            out.u16(q.qclass or if (q.unicastResponse) UNICAST_RESPONSE_BIT else 0)
        }
        return out.toByteArray()
    }

    fun decode(buf: ByteArray, offset: Int = 0, length: Int = buf.size - offset): DnsMessage {
        val r = ByteReader(buf, offset, offset + length)
        val id = r.u16()
        val flags = r.u16()
        val qd = r.u16()
        val an = r.u16()
        val ns = r.u16()
        val ar = r.u16()
        if (qd + an + ns + ar > MAX_RECORDS) throw MalformedPacketException("Demasiados registros")

        val questions = List(qd) {
            val name = readName(r)
            val type = r.u16()
            val cls = r.u16()
            DnsQuestion(name, type, unicastResponse = cls and UNICAST_RESPONSE_BIT != 0, qclass = cls and UNICAST_RESPONSE_BIT.inv())
        }
        return DnsMessage(
            id = id,
            isResponse = flags and 0x8000 != 0,
            rcode = flags and 0x000F,
            questions = questions,
            answers = List(an) { readRecord(r) },
            authorities = List(ns) { readRecord(r) },
            additionals = List(ar) { readRecord(r) },
        )
    }

    /** `192.168.1.20` → `20.1.168.192.in-addr.arpa`. */
    fun reverseName(ip: Ipv4Address): String =
        ip.toString().split('.').reversed().joinToString(".") + ".in-addr.arpa"

    private fun readRecord(r: ByteReader): DnsRecord {
        val name = readName(r)
        val type = r.u16()
        r.u16() // clase (en mDNS el bit alto es cache-flush; no se usa)
        val ttl = r.u32()
        val rdLength = r.u16()
        if (rdLength > r.remaining) throw MalformedPacketException("RDATA truncado")
        val rdStart = r.pos
        val data = when (type) {
            DnsType.A -> if (rdLength == 4) DnsRData.A(Ipv4Address.fromBytes(r.bytes(4))) else DnsRData.Unknown(type)
            DnsType.AAAA -> if (rdLength == 16) DnsRData.Aaaa(r.bytes(16)) else DnsRData.Unknown(type)
            DnsType.PTR -> DnsRData.Ptr(readName(r))
            DnsType.SRV -> DnsRData.Srv(r.u16(), r.u16(), r.u16(), readName(r))
            DnsType.TXT -> DnsRData.Txt(readTxt(r, rdStart + rdLength))
            else -> DnsRData.Unknown(type)
        }
        // Se salta al final del RDATA tal como lo declara el registro, se haya leído o no entero.
        r.pos = rdStart + rdLength
        return DnsRecord(name, type, ttl, data)
    }

    private fun readTxt(r: ByteReader, end: Int): List<String> {
        val entries = mutableListOf<String>()
        while (r.pos < end) {
            val len = r.u8()
            if (r.pos + len > end) throw MalformedPacketException("TXT truncado")
            entries += r.bytes(len).toString(Charsets.UTF_8)
        }
        return entries
    }

    private fun readName(r: ByteReader): String {
        val labels = mutableListOf<String>()
        var totalLength = 0
        var jumps = 0
        var cursor = r.pos
        var returnPos = -1

        while (true) {
            val len = r.u8At(cursor)
            when {
                len == 0 -> {
                    cursor += 1
                    break
                }
                len and 0xC0 == 0xC0 -> {
                    if (++jumps > MAX_POINTER_JUMPS) throw MalformedPacketException("Bucle de compresión")
                    val pointer = ((len and 0x3F) shl 8) or r.u8At(cursor + 1)
                    if (returnPos < 0) returnPos = cursor + 2
                    // Los punteros de compresión son relativos al inicio del mensaje DNS.
                    cursor = r.messageStart + pointer
                }
                len and 0xC0 != 0 -> throw MalformedPacketException("Tipo de etiqueta no soportado")
                else -> {
                    totalLength += len + 1
                    if (totalLength > MAX_NAME_LENGTH) throw MalformedPacketException("Nombre demasiado largo")
                    labels += r.bytesAt(cursor + 1, len).toString(Charsets.UTF_8)
                    cursor += len + 1
                }
            }
        }
        r.pos = if (returnPos >= 0) returnPos else cursor
        return labels.joinToString(".")
    }

    private fun ByteArrayOutputStream.u16(value: Int) {
        write((value ushr 8) and 0xFF)
        write(value and 0xFF)
    }

    private fun ByteArrayOutputStream.writeName(name: String) {
        val trimmed = name.trimEnd('.')
        var total = 0
        if (trimmed.isNotEmpty()) {
            for (label in trimmed.split('.')) {
                val bytes = label.toByteArray(Charsets.UTF_8)
                require(bytes.isNotEmpty() && bytes.size <= MAX_LABEL_LENGTH) { "Etiqueta DNS no válida: '$label'" }
                total += bytes.size + 1
                require(total < MAX_NAME_LENGTH) { "Nombre DNS demasiado largo" }
                write(bytes.size)
                write(bytes)
            }
        }
        write(0)
    }
}
