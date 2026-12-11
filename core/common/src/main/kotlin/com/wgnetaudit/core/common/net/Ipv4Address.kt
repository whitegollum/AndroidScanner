// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.common.net

/**
 * Dirección IPv4 representada como entero sin signo de 32 bits (en un [Int] con signo).
 * Inmutable y sin dependencias de `java.net`, para poder usarse en dominio y tests JVM.
 */
@JvmInline
@kotlinx.serialization.Serializable(with = Ipv4AddressSerializer::class)
value class Ipv4Address(val bits: Int) : Comparable<Ipv4Address> {

    /** Valor numérico sin signo (0..4294967295). */
    val unsigned: Long get() = bits.toLong() and 0xFFFF_FFFFL

    fun toBytes(): ByteArray = byteArrayOf(
        (bits ushr 24).toByte(),
        (bits ushr 16).toByte(),
        (bits ushr 8).toByte(),
        bits.toByte(),
    )

    operator fun plus(offset: Int): Ipv4Address = Ipv4Address(bits + offset)

    override fun compareTo(other: Ipv4Address): Int = unsigned.compareTo(other.unsigned)

    override fun toString(): String =
        "${(bits ushr 24) and 0xFF}.${(bits ushr 16) and 0xFF}.${(bits ushr 8) and 0xFF}.${bits and 0xFF}"

    companion object {
        fun fromBytes(bytes: ByteArray): Ipv4Address {
            require(bytes.size == 4) { "Una dirección IPv4 tiene 4 bytes, recibidos ${bytes.size}" }
            return Ipv4Address(
                ((bytes[0].toInt() and 0xFF) shl 24) or
                    ((bytes[1].toInt() and 0xFF) shl 16) or
                    ((bytes[2].toInt() and 0xFF) shl 8) or
                    (bytes[3].toInt() and 0xFF),
            )
        }

        /** Parsea notación decimal con puntos estricta (sin ceros a la izquierda ambiguos). */
        fun parse(text: String): Ipv4Address =
            parseOrNull(text) ?: throw IllegalArgumentException("Dirección IPv4 no válida: '$text'")

        fun parseOrNull(text: String): Ipv4Address? {
            val parts = text.trim().split('.')
            if (parts.size != 4) return null
            var bits = 0
            for (part in parts) {
                if (part.isEmpty() || part.length > 3 || !part.all(Char::isDigit)) return null
                if (part.length > 1 && part[0] == '0') return null
                val octet = part.toInt()
                if (octet > 255) return null
                bits = (bits shl 8) or octet
            }
            return Ipv4Address(bits)
        }
    }
}
