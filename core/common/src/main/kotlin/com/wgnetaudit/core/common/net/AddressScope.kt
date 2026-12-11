// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.common.net

/** Conjunto de direcciones que se escanea: un bloque CIDR o un rango contiguo (SPEC-001 D-48). */
interface AddressScope {
    operator fun contains(address: Ipv4Address): Boolean

    /** Direcciones de host, en orden ascendente. */
    fun hosts(): Sequence<Ipv4Address>

    /** Número de direcciones de host. */
    val hostCount: Long
}

/** Rango contiguo de direcciones, ambos extremos incluidos. */
data class Ipv4Range(val first: Ipv4Address, val last: Ipv4Address) : AddressScope {
    init {
        require(first <= last) { "Rango invertido: $first – $last" }
    }

    override fun contains(address: Ipv4Address): Boolean = address in first..last

    override fun hosts(): Sequence<Ipv4Address> {
        val end = last.unsigned
        return generateSequence(first.unsigned) { if (it < end) it + 1 else null }.map { Ipv4Address(it.toInt()) }
    }

    override val hostCount: Long get() = last.unsigned - first.unsigned + 1

    override fun toString(): String = "$first – $last"
}
