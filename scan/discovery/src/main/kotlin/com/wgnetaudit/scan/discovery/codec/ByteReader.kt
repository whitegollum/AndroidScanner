// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery.codec

/** Error de formato en un paquete recibido de la red. Todo paquete se trata como hostil (NFR-07). */
class MalformedPacketException(message: String) : Exception(message)

/** Lector con comprobación de límites: nunca lee fuera de `[start, end)`. */
internal class ByteReader(private val buf: ByteArray, private val start: Int = 0, val end: Int = buf.size) {
    val messageStart: Int get() = start

    init {
        if (start < 0 || end > buf.size || start > end) throw MalformedPacketException("Rango no válido")
    }

    var pos: Int = start
        set(value) {
            if (value < start || value > end) throw MalformedPacketException("Posición $value fuera del paquete")
            field = value
        }

    val remaining: Int get() = end - pos

    fun u8(): Int {
        need(1)
        return buf[pos++].toInt() and 0xFF
    }

    fun u16(): Int = (u8() shl 8) or u8()

    fun u32(): Long = (u16().toLong() shl 16) or u16().toLong()

    fun bytes(count: Int): ByteArray {
        need(count)
        return buf.copyOfRange(pos, pos + count).also { pos += count }
    }

    fun skip(count: Int) {
        need(count)
        pos += count
    }

    /** Lectura absoluta para seguir punteros de compresión DNS sin mover la posición. */
    fun u8At(index: Int): Int {
        if (index < start || index >= end) throw MalformedPacketException("Puntero $index fuera del paquete")
        return buf[index].toInt() and 0xFF
    }

    fun bytesAt(index: Int, count: Int): ByteArray {
        if (index < start || count < 0 || index + count > end) throw MalformedPacketException("Lectura fuera del paquete")
        return buf.copyOfRange(index, index + count)
    }

    private fun need(count: Int) {
        if (count < 0 || pos + count > end) throw MalformedPacketException("Paquete truncado")
    }
}
