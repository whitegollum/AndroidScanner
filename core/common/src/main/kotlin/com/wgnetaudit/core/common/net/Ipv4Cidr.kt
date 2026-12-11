// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.common.net

/**
 * Bloque IPv4 en notación CIDR. La dirección base siempre se normaliza a la dirección de red.
 */
@ConsistentCopyVisibility
@kotlinx.serialization.Serializable(with = Ipv4CidrSerializer::class)
data class Ipv4Cidr private constructor(val network: Ipv4Address, val prefixLength: Int) : AddressScope {

    val mask: Int get() = maskFor(prefixLength)

    val broadcast: Ipv4Address get() = Ipv4Address(network.bits or mask.inv())

    /** Número total de direcciones del bloque. */
    val size: Long get() = 1L shl (32 - prefixLength)

    /**
     * Direcciones asignables a hosts. En /31 (RFC 3021) y /32 todas las direcciones son de host;
     * en el resto se excluyen la dirección de red y la de broadcast.
     */
    override val hostCount: Long get() = if (prefixLength >= 31) size else size - 2

    val firstHost: Ipv4Address get() = if (prefixLength >= 31) network else network + 1

    val lastHost: Ipv4Address get() = if (prefixLength >= 31) broadcast else Ipv4Address(broadcast.bits - 1)

    override operator fun contains(address: Ipv4Address): Boolean = (address.bits and mask) == network.bits

    operator fun contains(other: Ipv4Cidr): Boolean =
        other.prefixLength >= prefixLength && other.network in this

    /** Secuencia perezosa de direcciones de host, en orden ascendente. */
    override fun hosts(): Sequence<Ipv4Address> {
        val first = firstHost.unsigned
        val last = lastHost.unsigned
        return generateSequence(first) { if (it < last) it + 1 else null }
            .map { Ipv4Address(it.toInt()) }
    }

    override fun toString(): String = "$network/$prefixLength"

    companion object {
        fun of(address: Ipv4Address, prefixLength: Int): Ipv4Cidr {
            require(prefixLength in 0..32) { "Prefijo fuera de rango: $prefixLength" }
            return Ipv4Cidr(Ipv4Address(address.bits and maskFor(prefixLength)), prefixLength)
        }

        fun parse(text: String): Ipv4Cidr {
            val slash = text.indexOf('/')
            require(slash > 0) { "Falta el prefijo en '$text'" }
            val prefix = text.substring(slash + 1).toIntOrNull()
                ?: throw IllegalArgumentException("Prefijo no válido en '$text'")
            return of(Ipv4Address.parse(text.substring(0, slash)), prefix)
        }

        private fun maskFor(prefixLength: Int): Int =
            if (prefixLength == 0) 0 else -1 shl (32 - prefixLength)
    }
}
