// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.network

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.common.net.Ipv4Range
import kotlinx.serialization.Serializable

/**
 * Tramo contiguo de segmentos /24 de una subred grande, por índice dentro de ella (SPEC-001 FR-NET-02).
 * Ambos extremos incluidos.
 */
@Serializable
data class ScanSegments(val first: Int, val last: Int) {
    init {
        require(first in 0..last) { "Segmentos no válidos: $first–$last" }
        require(size <= MAX) { "Como mucho $MAX segmentos" }
    }

    val size: Int get() = last - first + 1

    /** Direcciones del tramo, sin la de red ni la de difusión de la subred. */
    fun range(subnet: Ipv4Cidr): Ipv4Range {
        require(last < count(subnet)) { "El segmento $last no está en $subnet" }
        val start = maxOf(segment(subnet, first).network, subnet.firstHost)
        val end = minOf(segment(subnet, last).broadcast, subnet.lastHost)
        return Ipv4Range(start, end)
    }

    companion object {
        const val PREFIX = 24
        const val MAX = 16

        /** Número de segmentos /24 de la subred (1 si es /24 o menor). */
        fun count(subnet: Ipv4Cidr): Int = if (subnet.prefixLength >= PREFIX) 1 else 1 shl (PREFIX - subnet.prefixLength)

        fun segment(subnet: Ipv4Cidr, index: Int): Ipv4Cidr =
            if (subnet.prefixLength >= PREFIX) subnet else Ipv4Cidr.of(Ipv4Address(subnet.network.bits + (index shl SHIFT)), PREFIX)

        /** Índice del segmento que contiene la dirección. */
        fun indexOf(subnet: Ipv4Cidr, address: Ipv4Address): Int =
            if (subnet.prefixLength >= PREFIX) 0 else ((address.unsigned - subnet.network.unsigned) ushr SHIFT).toInt()

        /** Solo el segmento del teléfono: lo que se escanea por defecto. */
        fun around(subnet: Ipv4Cidr, self: Ipv4Address): ScanSegments = indexOf(subnet, self).let { ScanSegments(it, it) }

        private const val SHIFT = 8
    }
}
