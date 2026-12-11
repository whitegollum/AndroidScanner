// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.TimeUnit

/**
 * Barrido ICMP Echo (FR-DISC-01). Hay varias implementaciones porque la disponibilidad de ICMP
 * sin root depende del dispositivo (SPEC-001 §6.2); el orquestador usa la primera disponible.
 */
interface IcmpSweeper {
    /** Nombre para mostrar en modo experto y en los registros. */
    val name: String

    /** Autocomprobación rápida y sin efectos visibles en la red. */
    fun isAvailable(): Boolean

    fun sweep(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit.Alive>
}

/** Ejecuta `/system/bin/ping` por host. Más lento, pero funciona aunque el kernel no permita ping sockets. */
class ExecPingSweeper(private val binary: File = File("/system/bin/ping")) : IcmpSweeper {
    override val name = "exec-ping"

    override fun isAvailable(): Boolean = binary.canExecute()

    @OptIn(ExperimentalCoroutinesApi::class)
    override fun sweep(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit.Alive> = channelFlow {
        val parallel = minOf(profile.globalConcurrency, MAX_PROCESSES)
        val io = Dispatchers.IO.limitedParallelism(parallel)
        val permits = Semaphore(parallel)
        val waitSeconds = ((profile.replyTimeoutMs + 999) / 1000).coerceAtLeast(1)
        for (host in hosts) {
            launch(io) {
                permits.withPermit {
                    pingOnce(host, waitSeconds)?.let { send(DiscoveryHit.Alive(host, DiscoveryMethod.ICMP, it)) }
                }
            }
        }
    }

    private fun pingOnce(host: Ipv4Address, waitSeconds: Int): Double? {
        val process = try {
            ProcessBuilder(binary.path, "-n", "-c", "1", "-W", waitSeconds.toString(), host.toString())
                .redirectErrorStream(true)
                .start()
        } catch (_: IOException) {
            return null
        }
        return try {
            val finished = process.waitFor(waitSeconds + 2L, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return null
            }
            val output = process.inputStream.bufferedReader().readText()
            if (process.exitValue() != 0) null else parseRtt(output) ?: 0.0
        } finally {
            process.destroy()
        }
    }

    internal companion object {
        private const val MAX_PROCESSES = 16
        private val RTT = Regex("time[=<]([0-9.]+) ?ms")

        fun parseRtt(output: String): Double? = RTT.find(output)?.groupValues?.get(1)?.toDoubleOrNull()
    }
}

/**
 * Último recurso: `InetAddress.isReachable`, que sin privilegios intenta TCP al puerto 7 (echo).
 * Un RST también cuenta como "alcanzable", así que detecta hosts sin servicios abiertos.
 */
class ReachableSweeper : IcmpSweeper {
    override val name = "is-reachable"

    override fun isAvailable(): Boolean = true

    @OptIn(ExperimentalCoroutinesApi::class)
    override fun sweep(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit.Alive> = channelFlow {
        val io = Dispatchers.IO.limitedParallelism(profile.globalConcurrency)
        for (host in hosts) {
            launch(io) {
                val start = System.nanoTime()
                val reachable = withContext(io) {
                    try {
                        InetAddress.getByAddress(host.toBytes()).isReachable(profile.replyTimeoutMs)
                    } catch (_: IOException) {
                        false
                    }
                }
                if (reachable) send(DiscoveryHit.Alive(host, DiscoveryMethod.ICMP, (System.nanoTime() - start) / 1_000_000.0))
            }
        }
    }
}

/** Mantiene activo el bloqueo multicast del Wi-Fi mientras dura el descubrimiento (PLT-08). */
fun interface MulticastLock {
    /** Adquiere el bloqueo; cerrar el resultado lo libera. */
    fun acquire(): AutoCloseable

    companion object {
        val NONE = MulticastLock { AutoCloseable { } }
    }
}
