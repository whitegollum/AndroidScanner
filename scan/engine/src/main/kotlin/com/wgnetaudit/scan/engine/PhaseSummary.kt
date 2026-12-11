// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol

/** Cifra que resume cada fase terminada del escaneo (FR-PORT-07). */
object PhaseSummary {
    /** [before]: hosts al empezar la fase; [after]: hosts al terminarla. */
    fun measure(phase: DiscoveryPhase, before: List<Host>, after: List<Host>): Int {
        val others = after.filterNot { it.isSelf }
        return when (phase) {
            DiscoveryPhase.ICMP -> others.size
            DiscoveryPhase.TCP_PING -> (others.size - before.count { !it.isSelf }).coerceAtLeast(0)
            DiscoveryPhase.NAMES -> others.count { it.displayName != null }
            DiscoveryPhase.PORTS_TCP -> others.sumOf { h -> h.ports.count { it.protocol == Protocol.TCP && it.state == PortState.OPEN } }
            DiscoveryPhase.PORTS_UDP -> others.sumOf { h -> h.ports.count { it.protocol == Protocol.UDP && it.state == PortState.OPEN } }
            DiscoveryPhase.SERVICES -> others.sumOf { h -> h.openPorts.count { it.fingerprint != null } }
            DiscoveryPhase.CHECKS -> others.count { it.checks?.isEmpty == false }
            DiscoveryPhase.VULNERABILITIES -> others.sumOf { h -> h.ports.sumOf { it.vulnerabilities?.affecting?.size ?: 0 } }
        }
    }
}
