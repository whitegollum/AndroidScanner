// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.AnnouncedService
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.HostName
import com.wgnetaudit.core.model.discovery.UpnpInfo

/** Una pista sobre un host. El orquestador las combina en un [com.wgnetaudit.core.model.discovery.Host]. */
sealed interface DiscoveryHit {
    val ip: Ipv4Address

    /** El host responde: está vivo. */
    data class Alive(override val ip: Ipv4Address, val method: DiscoveryMethod, val rttMs: Double? = null) : DiscoveryHit

    data class Name(override val ip: Ipv4Address, val name: HostName) : DiscoveryHit

    data class Services(
        override val ip: Ipv4Address,
        val services: List<AnnouncedService>,
        val txt: Map<String, String> = emptyMap(),
    ) : DiscoveryHit

    data class Upnp(override val ip: Ipv4Address, val info: UpnpInfo) : DiscoveryHit

    data class Netbios(override val ip: Ipv4Address, val workstation: String?, val group: String?) : DiscoveryHit

    data class Mac(override val ip: Ipv4Address, val mac: String, val method: DiscoveryMethod) : DiscoveryHit
}
