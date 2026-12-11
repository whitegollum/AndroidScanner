// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.ports

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.PortSummary
import com.wgnetaudit.scan.discovery.ConnectOutcome
import com.wgnetaudit.scan.discovery.TcpPinger
import com.wgnetaudit.scan.discovery.TimingProfile
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicInteger

class TcpPortScannerTest {
    private val a = Ipv4Address.parse("192.168.1.10")
    private val b = Ipv4Address.parse("192.168.1.11")

    @Test
    fun `clasifica puertos y resume por host`() = runBlocking {
        val outcomes = mapOf(22 to ConnectOutcome.OPEN, 80 to ConnectOutcome.REFUSED, 443 to ConnectOutcome.TIMEOUT)
        val calls = AtomicInteger()
        val scanner = TcpPortScanner { _, port, _ -> calls.incrementAndGet(); outcomes.getValue(port) }
        val events = scanner.scan(listOf(PortScanTarget(a)), listOf(22, 80, 443), TimingProfile.AGGRESSIVE).toList()

        val open = events.filterIsInstance<TcpScanEvent.OpenPort>().single().port
        assertEquals(22, open.port)
        assertEquals(PortState.OPEN, open.state)
        assertEquals("ssh", open.serviceHint)
        val done = events.filterIsInstance<TcpScanEvent.HostDone>().single()
        assertEquals(PortSummary(tcpScanned = 3, tcpClosed = 1, tcpFiltered = 1), done.summary)
        assertEquals(3, calls.get(), "Perfil agresivo: sin reintentos")
    }

    @Test
    fun `reintenta los timeouts segun el perfil`() = runBlocking {
        val calls = AtomicInteger()
        val scanner = TcpPortScanner { _, _, _ -> calls.incrementAndGet(); ConnectOutcome.TIMEOUT }
        scanner.scan(listOf(PortScanTarget(a)), listOf(1, 2), TimingProfile.NORMAL).toList()
        assertEquals(4, calls.get(), "Normal: 1 reintento por puerto")
    }

    @Test
    fun `abandona un host inalcanzable`() = runBlocking {
        val calls = AtomicInteger()
        val scanner = TcpPortScanner { host, _, _ ->
            if (host == a) calls.incrementAndGet()
            if (host == a) ConnectOutcome.UNREACHABLE else ConnectOutcome.REFUSED
        }
        val ports = (1..200).toList()
        val events = scanner.scan(listOf(PortScanTarget(a), PortScanTarget(b)), ports, TimingProfile.STEALTH.copyForTest()).toList()
        val doneA = events.filterIsInstance<TcpScanEvent.HostDone>().first { it.ip == a }
        assertTrue(doneA.abandoned)
        assertTrue(calls.get() < 100, "No se sondean todos los puertos del host inalcanzable (${calls.get()})")
        val doneB = events.filterIsInstance<TcpScanEvent.HostDone>().first { it.ip == b }
        assertEquals(200, doneB.summary.tcpClosed)
    }

    @Test
    fun `contra un servidor real en loopback`() = runBlocking {
        ServerSocket(0).use { server ->
            val free = ServerSocket(0).use { it.localPort }
            val events = TcpPortScanner(connector = TcpPinger::blockingConnect)
                .scan(listOf(PortScanTarget(Ipv4Address.parse("127.0.0.1"))), listOf(server.localPort, free), TimingProfile.AGGRESSIVE)
                .toList()
            assertEquals(server.localPort, events.filterIsInstance<TcpScanEvent.OpenPort>().single().port.port)
            assertEquals(1, events.filterIsInstance<TcpScanEvent.HostDone>().single().summary.tcpClosed)
        }
    }

    /** El perfil sigiloso tiene 50 pps: en el test se usa el agresivo para no esperar. */
    private fun TimingProfile.copyForTest() = TimingProfile.AGGRESSIVE
}

class PacingTest {
    @Test
    fun `estimador de rtt ajusta el timeout dentro de los limites`() {
        val est = RttEstimator(minTimeoutMs = 300, maxTimeoutMs = 800)
        assertEquals(800, est.timeoutMs(), "Sin muestras: el máximo del perfil")
        repeat(10) { est.sample(5.0) }
        assertEquals(300, est.timeoutMs(), "LAN rápida: el suelo")
        val slow = RttEstimator(300, 800, seedMs = 150.0)
        assertEquals(450, slow.timeoutMs())
    }

    @Test
    fun `limitador espera entre intentos y frena ante errores`() = runTest {
        var now = 0L
        val sleeps = mutableListOf<Long>()
        val limiter = RateLimiter(100, clock = { now }, sleep = { sleeps += it; now += it * 1_000_000 })
        repeat(3) { limiter.acquire() }
        assertEquals(listOf(10L, 10L), sleeps)
        limiter.onLocalError()
        assertEquals(50.0, limiter.rate)
        repeat(30) { limiter.onSuccess() }
        assertEquals(100.0, limiter.rate)
    }
}

class PortCatalogTest {
    @Test
    fun `listas de puertos`() {
        assertTrue(PortCatalog.quick.size in 80..120)
        assertEquals(80, PortCatalog.quick.first())
        assertEquals(PortCatalog.quick.size, PortCatalog.quick.toSet().size, "Sin duplicados")
        assertTrue(PortCatalog.standard.containsAll((1..1024).toList()))
        assertEquals(PortCatalog.quick, PortCatalog.standard.take(PortCatalog.quick.size))
        assertEquals(65535, PortCatalog.ports(PortSelection.FULL).size)
        assertEquals("cwmp", PortCatalog.serviceName(7547))
        assertNull(PortCatalog.serviceName(4))
    }

    @Test
    fun `lista personalizada`() {
        assertEquals(listOf(22, 80, 8000, 8001, 8002), PortCatalog.parseCustom("22, 80,8000-8002"))
        assertNull(PortCatalog.parseCustom("22,abc"))
        assertNull(PortCatalog.parseCustom("0"))
        assertNull(PortCatalog.parseCustom("90-80"))
    }
}

class ScannerStressTest {
    /**
     * NFR-03: una /22 con 1000 puertos (≈1 M sondas) con un conector instantáneo no debe agotar la
     * memoria ni superar la concurrencia del perfil.
     */
    @org.junit.jupiter.api.Test
    fun `red grande sin desbordar memoria ni concurrencia`() = runBlocking {
        val inFlight = AtomicInteger()
        var maxInFlight = 0
        val targets = (1..1022).map { PortScanTarget(Ipv4Address(0x0A000000 + it)) }
        val ports = PortCatalog.standard.take(1000)
        val done = AtomicInteger()
        val scanner = TcpPortScanner(
            connector = { _, _, _ ->
                val now = inFlight.incrementAndGet()
                synchronized(this) { if (now > maxInFlight) maxInFlight = now }
                inFlight.decrementAndGet()
                ConnectOutcome.REFUSED
            },
            // Sin el tope real de paquetes por segundo: se mide memoria y concurrencia, no el ritmo.
            rateLimiter = { RateLimiter(100_000_000) },
        )
        val profile = TimingProfile.AGGRESSIVE
        scanner.scan(targets, ports, profile) { done.incrementAndGet() }.collect { }
        assertEquals(targets.size * ports.size, done.get())
        assertTrue(maxInFlight <= profile.globalConcurrency, "En vuelo: $maxInFlight")
    }
}
