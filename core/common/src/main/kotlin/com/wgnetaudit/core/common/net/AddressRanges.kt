// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.common.net

/**
 * Rangos IPv4 que la app considera "red local" y por tanto auditables (SPEC-001 ETH-01).
 */
object AddressRanges {
    val RFC1918: List<Ipv4Cidr> = listOf(
        Ipv4Cidr.parse("10.0.0.0/8"),
        Ipv4Cidr.parse("172.16.0.0/12"),
        Ipv4Cidr.parse("192.168.0.0/16"),
    )

    /** Shared Address Space (CGNAT), RFC 6598. */
    val RFC6598: Ipv4Cidr = Ipv4Cidr.parse("100.64.0.0/10")

    /** Link-local, RFC 3927. */
    val LINK_LOCAL: Ipv4Cidr = Ipv4Cidr.parse("169.254.0.0/16")

    val AUDITABLE: List<Ipv4Cidr> = RFC1918 + RFC6598 + LINK_LOCAL

    fun isAuditable(address: Ipv4Address): Boolean = AUDITABLE.any { address in it }

    /** Un bloque es auditable solo si cae entero dentro de un rango permitido. */
    fun isAuditable(cidr: Ipv4Cidr): Boolean = AUDITABLE.any { cidr in it }
}
