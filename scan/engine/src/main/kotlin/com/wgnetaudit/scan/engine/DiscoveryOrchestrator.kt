// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.scan.discovery.DiscoveryHit
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.scan.fingerprint.FingerprintTarget
import com.wgnetaudit.scan.ports.PortCatalog
import com.wgnetaudit.scan.ports.PortScanTarget
import com.wgnetaudit.scan.ports.TcpScanEvent
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicLong

enum class DiscoveryPhase { ICMP, TCP_PING, NAMES, PORTS_TCP, PORTS_UDP, SERVICES, CHECKS, VULNERABILITIES }

sealed interface DiscoveryEvent {
    data class PhaseStarted(val phase: DiscoveryPhase) : DiscoveryEvent
    /** Progreso global del escaneo, de 0 a 1. */
    data class Progress(val fraction: Float) : DiscoveryEvent
    data class HostsChanged(val hosts: List<Host>) : DiscoveryEvent
    data class IcmpMethodSelected(val name: String?) : DiscoveryEvent
    data class Finished(val hostCount: Int) : DiscoveryEvent
}

/**
 * Escaneo completo (SPEC-001 §4.3, §4.4, §6.4):
 * 1. mDNS y SSDP escuchan en segundo plano durante el descubrimiento.
 * 2. Barrido ICMP de la subred.
 * 3. TCP ping a los hosts que no respondieron a ICMP.
 * 4. Lectura oportunista de ARP y resolución de nombres (NetBIOS, mDNS inverso, PTR) de los vivos.
 * 5. Escaneo de puertos TCP de los vivos, por prioridad (§9.2).
 * 6. Sondas UDP específicas.
 * 7. Identificación de servicios de los puertos abiertos.
 * 8. Búsqueda de vulnerabilidades conocidas de los servicios identificados.
 */
/** Punto de reanudación: última fase completada y hosts conocidos hasta entonces (§9.4, D-31). */
data class ResumePoint(val completedPhase: DiscoveryPhase, val hosts: List<Host>)

class DiscoveryOrchestrator(private val sources: DiscoverySources) {

    fun run(request: ScanRequest, resume: ResumePoint? = null): Flow<DiscoveryEvent> = channelFlow {
        val target = request.scope
        val profile = request.profile
        val accumulator = HostAccumulator(target, request.self, request.gateway)
        resume?.let { accumulator.seed(it.hosts) }
        val mutex = Mutex()
        fun done(phase: DiscoveryPhase) = resume != null && resume.completedPhase >= phase

        suspend fun publishIf(changed: Boolean) {
            if (changed) send(DiscoveryEvent.HostsChanged(accumulator.snapshot()))
        }

        suspend fun apply(hit: DiscoveryHit) = mutex.withLock { publishIf(accumulator.apply(hit)) }

        send(DiscoveryEvent.HostsChanged(accumulator.snapshot()))
        if (!done(DiscoveryPhase.NAMES)) sources.acquireMulticast().use {
            val passive = launch { sources.passive(target, profile).collect { apply(it) } }

            val candidates = target.hosts().filter { it != request.self }.toList()

            send(DiscoveryEvent.PhaseStarted(DiscoveryPhase.ICMP))
            send(DiscoveryEvent.IcmpMethodSelected(sources.icmpMethod))
            sources.icmp(candidates, profile).collect { apply(it) }
            send(DiscoveryEvent.Progress(ICMP_END))

            send(DiscoveryEvent.PhaseStarted(DiscoveryPhase.TCP_PING))
            val alive = mutex.withLock { accumulator.aliveIps }
            val pending = candidates.filter { it !in alive }
            val pingProgress = progressReporter(pending.size.toLong(), ICMP_END, TCP_PING_END)
            sources.tcpPing(pending, profile) { pingProgress() }.collect { apply(it) }
            send(DiscoveryEvent.Progress(TCP_PING_END))

            // Los anuncios multicast pueden seguir llegando; se espera a que cierre su ventana.
            passive.join()
            sources.arp(target).forEach { apply(it) }

            send(DiscoveryEvent.PhaseStarted(DiscoveryPhase.NAMES))
            val named = mutex.withLock { accumulator.aliveIps }.filter { it != request.self }.sorted()
            sources.names(named, request.dnsServers, profile).collect { apply(it) }
            send(DiscoveryEvent.Progress(NAMES_END))
        }

        // Puertos TCP: también el propio teléfono (p. ej. ADB por red abierto).
        if (!done(DiscoveryPhase.PORTS_TCP)) {
        send(DiscoveryEvent.PhaseStarted(DiscoveryPhase.PORTS_TCP))
        val hosts = mutex.withLock { prioritize(accumulator.snapshot()) }
        val ports = PortCatalog.ports(request.ports)
        val targets = hosts.map { PortScanTarget(it.ip, it.rttMs) }
        val portProgress = progressReporter(targets.size.toLong() * ports.size, NAMES_END, PORTS_TCP_END)
        sources.tcpPorts(targets, ports, profile) { portProgress() }.collect { event ->
            mutex.withLock {
                publishIf(
                    when (event) {
                        is TcpScanEvent.OpenPort -> accumulator.addPort(event.ip, event.port)
                        is TcpScanEvent.HostDone -> accumulator.setTcpSummary(event.ip, event.summary)
                    },
                )
            }
        }
        send(DiscoveryEvent.Progress(PORTS_TCP_END))
        }

        if (!done(DiscoveryPhase.PORTS_UDP)) {
        send(DiscoveryEvent.PhaseStarted(DiscoveryPhase.PORTS_UDP))
        val hosts = mutex.withLock { prioritize(accumulator.snapshot()) }
        sources.udpProbes(hosts.map { it.ip }.filter { it != request.self }, profile, request.snmpPublic).collect { result ->
            mutex.withLock {
                var changed = accumulator.setUdpSummary(result.ip, result.probed, result.noResponse)
                result.open.forEach { changed = accumulator.addPort(result.ip, it) || changed }
                publishIf(changed)
            }
        }
        send(DiscoveryEvent.Progress(PORTS_UDP_END))
        }

        // Identificación de servicios de todos los puertos TCP abiertos (FR-FP-01).
        if (!done(DiscoveryPhase.SERVICES)) {
        send(DiscoveryEvent.PhaseStarted(DiscoveryPhase.SERVICES))
        val fingerprintTargets = mutex.withLock { accumulator.snapshot() }
            .flatMap { host -> host.openPorts.filter { it.protocol == Protocol.TCP }.map { FingerprintTarget(host.ip, it) } }
        val fpProgress = progressReporter(fingerprintTargets.size.toLong(), PORTS_UDP_END, SERVICES_END)
        sources.fingerprint(fingerprintTargets, profile) { fpProgress() }.collect { result ->
            mutex.withLock { publishIf(accumulator.setFingerprint(result.ip, result.port)) }
        }
        send(DiscoveryEvent.Progress(SERVICES_END))
        }

        // Comprobaciones automáticas de configuración: solo lectura y sin credenciales (FR-INT-16).
        if (request.deviceChecks && !done(DiscoveryPhase.CHECKS)) {
            send(DiscoveryEvent.PhaseStarted(DiscoveryPhase.CHECKS))
            val hosts = prioritize(mutex.withLock { accumulator.snapshot() })
            val total = hosts.sumOf { sources.deviceCheckCount(it) }.toLong()
            val checkProgress = progressReporter(total, SERVICES_END, CHECKS_END)
            sources.deviceChecks(hosts, profile) { checkProgress() }.collect { (ip, checks) ->
                mutex.withLock { publishIf(accumulator.setChecks(ip, checks)) }
            }
        }
        send(DiscoveryEvent.Progress(CHECKS_END))

        // Vulnerabilidades: una consulta por producto/versión único, por prioridad de host (FR-VULN-01/04).
        send(DiscoveryEvent.PhaseStarted(DiscoveryPhase.VULNERABILITIES))
        val plan = VulnerabilityPlan.build(prioritize(mutex.withLock { accumulator.snapshot() }))
        val vulnProgress = progressReporter(plan.lookups.size.toLong(), CHECKS_END, 1f)
        sources.vulnerabilities(plan.lookups) { vulnProgress() }.collect { (lookup, report) ->
            mutex.withLock {
                var changed = false
                plan.targets[lookup.key].orEmpty().forEach { t -> changed = accumulator.setVulnerabilities(t.ip, t.port, report, t.protocol) || changed }
                publishIf(changed)
            }
        }
        send(DiscoveryEvent.Progress(1f))
        send(DiscoveryEvent.Finished(mutex.withLock { accumulator.aliveIps.size }))
    }

    /** Devuelve una función que informa del progreso entre [from] y [to] sin inundar de eventos. */
    private fun kotlinx.coroutines.channels.ProducerScope<DiscoveryEvent>.progressReporter(
        total: Long,
        from: Float,
        to: Float,
    ): () -> Unit {
        val done = AtomicLong()
        val step = (total / PROGRESS_STEPS).coerceAtLeast(1)
        return {
            val n = done.incrementAndGet()
            if (n % step == 0L || n == total) trySend(DiscoveryEvent.Progress(from + (to - from) * n / total.coerceAtLeast(1)))
        }
    }

    internal companion object {
        const val ICMP_END = 0.1f
        const val TCP_PING_END = 0.35f
        const val NAMES_END = 0.45f
        const val PORTS_TCP_END = 0.65f
        const val PORTS_UDP_END = 0.72f
        const val SERVICES_END = 0.86f
        const val CHECKS_END = 0.92f
        const val PROGRESS_STEPS = 100

        /**
         * Orden de escaneo de puertos (§9.2): primero el router, después los que anuncian servicios
         * (más probable que tengan puertos abiertos), luego el resto y por último el propio teléfono.
         */
        fun prioritize(hosts: List<Host>): List<Host> = hosts.sortedWith(
            compareBy<Host>(
                { if (it.isGateway) 0 else if (it.isSelf) 3 else if (it.services.isNotEmpty() || it.upnp != null) 1 else 2 },
                { it.ip },
            ),
        )
    }
}
