// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.network

import com.wgnetaudit.core.common.net.AddressRanges
import com.wgnetaudit.core.common.net.Ipv4Cidr

/** Resultado de evaluar si la red actual se puede escanear (SPEC-001 FR-NET-02, ETH-01). */
sealed interface ScanEligibility {
    data class Allowed(val target: Ipv4Cidr, val warnings: List<Warning> = emptyList()) : ScanEligibility
    data class Blocked(val reason: BlockReason) : ScanEligibility

    enum class BlockReason { NO_CONNECTION, NOT_WIFI, VPN_ACTIVE, NO_IPV4, NOT_PRIVATE_RANGE }

    enum class Warning {
        /** Subred mayor que /22 (más de 1024 direcciones): se propondrá limitar el rango. */
        SUBNET_TOO_LARGE,

        /** La red es de pago por uso: las consultas a bases de datos externas consumen datos. */
        METERED,
    }
}

object ScanEligibilityPolicy {

    /** Prefijo mínimo a partir del cual no se avisa (/22 = 1024 direcciones). */
    const val LARGE_SUBNET_PREFIX = 22

    fun evaluate(state: NetworkState): ScanEligibility = when (state) {
        NetworkState.Disconnected -> ScanEligibility.Blocked(ScanEligibility.BlockReason.NO_CONNECTION)

        is NetworkState.NonWifi -> ScanEligibility.Blocked(
            if (state.transport == Transport.VPN) {
                ScanEligibility.BlockReason.VPN_ACTIVE
            } else {
                ScanEligibility.BlockReason.NOT_WIFI
            },
        )

        is NetworkState.Wifi -> evaluateWifi(state.link)
    }

    private fun evaluateWifi(link: LinkInfo): ScanEligibility {
        val subnet = link.subnet
        if (link.ipv4 == null || subnet == null) {
            return ScanEligibility.Blocked(ScanEligibility.BlockReason.NO_IPV4)
        }
        if (!AddressRanges.isAuditable(subnet)) {
            return ScanEligibility.Blocked(ScanEligibility.BlockReason.NOT_PRIVATE_RANGE)
        }
        val warnings = buildList {
            if (subnet.prefixLength < LARGE_SUBNET_PREFIX) add(ScanEligibility.Warning.SUBNET_TOO_LARGE)
            if (link.metered) add(ScanEligibility.Warning.METERED)
        }
        return ScanEligibility.Allowed(subnet, warnings)
    }
}
