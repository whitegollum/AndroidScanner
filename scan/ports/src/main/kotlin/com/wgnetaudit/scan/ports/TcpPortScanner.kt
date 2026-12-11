// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.ports

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.PortSummary
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.scan.discovery.ConnectOutcome
import com.wgnetaudit.scan.discovery.TcpPinger
import com.wgnetaudit.scan.discovery.TimingProfile
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Host a escanear, con su RTT del descubrimiento como semilla del tiempo de espera. */
data class PortScanTarget(val ip: Ipv4Address, val rttHintMs: Double? = null)

sealed interface TcpScanEvent {
    val ip: Ipv4Address

    /** Puerto abierto encontrado (se emite en cuanto aparece, para la UI en vivo). */
    data class OpenPort(override val ip: Ipv4Address, val port: PortObservation) : TcpScanEvent

    /** Host terminado, con el recuento de lo escaneado. */
    data class HostDone(override val ip: Ipv4Address, val summary: PortSummary, val abandoned: Boolean) : TcpScanEvent
}

/**
 * TCP connect scan (SPEC-001 FR-PORT-01): sin root no hay SYN scan, así que se completa el
 * handshake con la API normal de sockets y se cierra con RST (`SO_LINGER 0`).
 *
 * Hosts en el orden recibido (prioridad, §9.2); dentro de cada host, puertos en el orden de la lista.
 */
class TcpPortScanner(
    /** Limitador de ritmo por perfil; sustituible en tests de carga. */
    private val rateLimiter: (packetsPerSecond: Int) -> RateLimiter = { RateLimiter(it) },
    private val connector: (Ipv4Address, Int, Int) -> ConnectOutcome = TcpPinger::blockingConnect,
) {
    @OptIn(ExperimentalCoroutinesApi::class)
    fun scan(
        targets: List<PortScanTarget>,
        ports: List<Int>,
        profile: TimingProfile,
        onProbeDone: () -> Unit = {},
    ): Flow<TcpScanEvent> = channelFlow {
        if (targets.isEmpty() || ports.isEmpty()) return@channelFlow
        val io = Dispatchers.IO.limitedParallelism(profile.globalConcurrency)
        val global = Semaphore(profile.globalConcurrency)
        val limiter = rateLimiter(profile.packetsPerSecond)
        // NFR-03: solo unos pocos hosts activos a la vez (los justos para llenar la concurrencia global),
        // así la memoria no crece con el tamaño de la red ni con la lista de puertos.
        val activeHosts = Semaphore(maxOf(1, profile.globalConcurrency / profile.perHostConcurrency) * 2)
        for (target in targets) {
            launch {
                activeHosts.withPermit {
                    val done = scanHost(target, ports, profile, io, global, limiter, onProbeDone) { send(TcpScanEvent.OpenPort(target.ip, it)) }
                    send(done)
                }
            }
        }
    }

    private suspend fun scanHost(
        target: PortScanTarget,
        ports: List<Int>,
        profile: TimingProfile,
        io: CoroutineDispatcher,
        global: Semaphore,
        limiter: RateLimiter,
        onProbeDone: () -> Unit,
        onOpen: suspend (PortObservation) -> Unit,
    ): TcpScanEvent.HostDone = coroutineScope {
        val estimator = RttEstimator(MIN_TIMEOUT_MS, profile.connectTimeoutMs, target.rttHintMs)
        // Índice compartido sobre la lista de puertos: sin copiarla ni encolarla por host (NFR-03).
        val next = AtomicInteger()
        val closed = AtomicInteger()
        val filtered = AtomicInteger()
        val unreachable = AtomicInteger()
        val answered = AtomicInteger()
        val scanned = AtomicInteger()
        val abandoned = AtomicBoolean(false)

        val workers = List(profile.perHostConcurrency.coerceAtMost(ports.size)) {
            launch {
                while (true) {
                    val index = next.getAndIncrement()
                    if (index >= ports.size) break
                    val port = ports[index]
                    if (abandoned.get()) { onProbeDone(); continue }
                    val outcome = probe(target.ip, port, profile, io, global, limiter, estimator)
                    scanned.incrementAndGet()
                    onProbeDone()
                    when (outcome.state) {
                        PortState.OPEN -> {
                            answered.incrementAndGet()
                            onOpen(PortObservation(port, Protocol.TCP, PortState.OPEN, outcome.latencyMs, PortCatalog.serviceName(port)))
                        }
                        PortState.CLOSED -> { answered.incrementAndGet(); closed.incrementAndGet() }
                        PortState.FILTERED -> filtered.incrementAndGet()
                        PortState.UNREACHABLE -> {
                            // El host se ha ido de la red (o nunca respondió a TCP): no se insiste.
                            if (unreachable.incrementAndGet() >= UNREACHABLE_LIMIT && answered.get() == 0) abandoned.set(true)
                        }
                        PortState.OPEN_FILTERED -> Unit
                    }
                }
            }
        }
        workers.forEach { it.join() }
        TcpScanEvent.HostDone(
            target.ip,
            PortSummary(tcpScanned = scanned.get(), tcpClosed = closed.get(), tcpFiltered = filtered.get() + unreachable.get()),
            abandoned.get(),
        )
    }

    private data class ProbeOutcome(val state: PortState, val latencyMs: Double?)

    private suspend fun probe(
        ip: Ipv4Address,
        port: Int,
        profile: TimingProfile,
        io: CoroutineDispatcher,
        global: Semaphore,
        limiter: RateLimiter,
        estimator: RttEstimator,
    ): ProbeOutcome {
        var attempt = 0
        while (true) {
            limiter.acquire()
            val timeout = estimator.timeoutMs()
            val start = System.nanoTime()
            val outcome = global.withPermit { withContext(io) { connector(ip, port, timeout) } }
            val elapsed = (System.nanoTime() - start) / 1_000_000.0
            when (outcome) {
                ConnectOutcome.OPEN -> { estimator.sample(elapsed); limiter.onSuccess(); return ProbeOutcome(PortState.OPEN, elapsed) }
                ConnectOutcome.REFUSED -> { estimator.sample(elapsed); limiter.onSuccess(); return ProbeOutcome(PortState.CLOSED, elapsed) }
                ConnectOutcome.UNREACHABLE -> return ProbeOutcome(PortState.UNREACHABLE, null)
                ConnectOutcome.ERROR -> limiter.onLocalError()
                ConnectOutcome.TIMEOUT -> Unit
            }
            if (attempt++ >= profile.retries) return ProbeOutcome(PortState.FILTERED, null)
        }
    }

    private companion object {
        /** Suelo del tiempo de espera: el Wi-Fi en ahorro de energía añade cientos de ms de latencia. */
        const val MIN_TIMEOUT_MS = 300
        const val UNREACHABLE_LIMIT = 3
    }
}
