// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.history

import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.discovery.Host

/** Cambios de puertos de un dispositivo presente en ambos escaneos. */
data class PortChanges(val host: Host, val opened: List<String>, val closed: List<String>)

/**
 * Comparación entre dos escaneos de la misma red (SPEC-001 FR-REP-01): dispositivos que aparecen
 * o desaparecen, puertos abiertos/cerrados, hallazgos nuevos/resueltos y cambio de nota.
 * Los dispositivos se emparejan por identidad estable (§7.3), no por IP.
 */
data class ScanDiff(
    val newHosts: List<Host>,
    val goneHosts: List<Host>,
    val portChanges: List<PortChanges>,
    val newFindings: List<Finding>,
    val resolvedFindings: List<Finding>,
    val scoreBefore: Int?,
    val scoreAfter: Int?,
) {
    val isEmpty: Boolean
        get() = newHosts.isEmpty() && goneHosts.isEmpty() && portChanges.isEmpty() && newFindings.isEmpty() && resolvedFindings.isEmpty()

    companion object {
        fun compute(before: ScanSnapshot, after: ScanSnapshot): ScanDiff {
            val beforeById = before.hosts.associateBy { identity(before, it) }
            val afterById = after.hosts.associateBy { identity(after, it) }
            val changes = afterById.mapNotNull { (id, now) ->
                val then = beforeById[id] ?: return@mapNotNull null
                val nowPorts = openLabels(now)
                val thenPorts = openLabels(then)
                val opened = (nowPorts - thenPorts).sorted()
                val closed = (thenPorts - nowPorts).sorted()
                if (opened.isEmpty() && closed.isEmpty()) null else PortChanges(now, opened, closed)
            }
            val beforeKeys = before.findings.map { it.key }.toSet()
            val afterKeys = after.findings.map { it.key }.toSet()
            return ScanDiff(
                newHosts = afterById.filterKeys { it !in beforeById }.values.toList(),
                goneHosts = beforeById.filterKeys { it !in afterById }.values.toList(),
                portChanges = changes,
                newFindings = after.findings.filter { it.key !in beforeKeys },
                resolvedFindings = before.findings.filter { it.key !in afterKeys },
                scoreBefore = before.score,
                scoreAfter = after.score,
            )
        }

        private fun identity(snapshot: ScanSnapshot, host: Host) = snapshot.identities[host.ip.toString()] ?: HostIdentity.keyOf(host)

        private fun openLabels(host: Host) = host.openPorts.map { it.label }.toSet()
    }
}
