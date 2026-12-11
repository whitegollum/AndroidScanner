// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException

/** Resultado de un intento de conexión TCP. */
enum class ConnectOutcome { OPEN, REFUSED, TIMEOUT, UNREACHABLE, ERROR }

/**
 * TCP ping (SPEC-001 FR-DISC-02): un host está vivo si un `connect()` a algún puerto sonda
 * completa (puerto abierto) o es rechazado con RST (puerto cerrado). Ambas respuestas prueban que
 * hay una pila TCP al otro lado.
 */
class TcpPinger(
    private val connector: (Ipv4Address, Int, Int) -> ConnectOutcome = ::blockingConnect,
) {
    @OptIn(ExperimentalCoroutinesApi::class)
    fun ping(
        hosts: List<Ipv4Address>,
        ports: List<Int>,
        profile: TimingProfile,
        onHostDone: () -> Unit = {},
    ): Flow<DiscoveryHit.Alive> = channelFlow {
        val io = Dispatchers.IO.limitedParallelism(profile.globalConcurrency)
        val global = Semaphore(profile.globalConcurrency)
        for (host in hosts) {
            launch(io) {
                val hit = probeHost(host, ports, profile, global, io)
                onHostDone()
                if (hit != null) send(hit)
            }
        }
    }

    private suspend fun probeHost(
        host: Ipv4Address,
        ports: List<Int>,
        profile: TimingProfile,
        global: Semaphore,
        io: CoroutineDispatcher,
    ): DiscoveryHit.Alive? = coroutineScope {
        val results = Channel<Pair<ConnectOutcome, Double>>(ports.size)
        val perHost = Semaphore(profile.perHostConcurrency.coerceAtMost(ports.size).coerceAtLeast(1))
        val jobs = ports.map { port ->
            launch {
                perHost.withPermit {
                    global.withPermit {
                        val start = System.nanoTime()
                        val outcome = withContext(io) { connector(host, port, profile.connectTimeoutMs) }
                        results.send(outcome to (System.nanoTime() - start) / 1_000_000.0)
                    }
                }
            }
        }
        var alive: DiscoveryHit.Alive? = null
        repeat(ports.size) {
            val (outcome, rtt) = results.receive()
            when (outcome) {
                ConnectOutcome.OPEN, ConnectOutcome.REFUSED -> {
                    alive = DiscoveryHit.Alive(host, DiscoveryMethod.TCP_PING, rtt)
                }
                // Sin ARP no hay nadie en esa IP: no tiene sentido probar el resto de puertos.
                ConnectOutcome.UNREACHABLE -> if (alive == null) {
                    jobs.forEach { it.cancel() }
                    return@coroutineScope null
                }
                ConnectOutcome.TIMEOUT, ConnectOutcome.ERROR -> Unit
            }
            if (alive != null) {
                jobs.forEach { it.cancel() }
                return@coroutineScope alive
            }
        }
        alive
    }

    companion object {
        /** Puertos sonda por defecto (FR-DISC-02). 62078 = servicio de sincronización de iOS. */
        val DEFAULT_PORTS = listOf(80, 443, 22, 445, 139, 8080, 62078)

        fun blockingConnect(host: Ipv4Address, port: Int, timeoutMs: Int): ConnectOutcome {
            val socket = Socket()
            return try {
                socket.setSoLinger(true, 0)
                socket.connect(InetSocketAddress(InetAddress.getByAddress(host.toBytes()), port), timeoutMs)
                ConnectOutcome.OPEN
            } catch (_: SocketTimeoutException) {
                ConnectOutcome.TIMEOUT
            } catch (_: NoRouteToHostException) {
                ConnectOutcome.UNREACHABLE
            } catch (e: ConnectException) {
                classify(e)
            } catch (_: IOException) {
                ConnectOutcome.ERROR
            } finally {
                try {
                    socket.close()
                } catch (_: IOException) {
                    // nada que hacer
                }
            }
        }

        /** Android y la JVM informan los errores de connect() en el mensaje (p. ej. "ECONNREFUSED"). */
        internal fun classify(e: ConnectException): ConnectOutcome {
            val text = (e.message.orEmpty() + " " + e.cause?.message.orEmpty()).lowercase()
            return when {
                "refused" in text || "econnrefused" in text -> ConnectOutcome.REFUSED
                "ehostunreach" in text || "no route" in text || "host unreachable" in text ||
                    "enetunreach" in text || "network is unreachable" in text -> ConnectOutcome.UNREACHABLE
                "timed out" in text || "etimedout" in text -> ConnectOutcome.TIMEOUT
                else -> ConnectOutcome.ERROR
            }
        }
    }
}
