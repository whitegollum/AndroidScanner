// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import app.cash.turbine.test
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.discovery.AnnouncedService
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.HostName
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.scan.discovery.DiscoveryHit
import com.wgnetaudit.scan.discovery.TimingProfile
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.PortSummary
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.scan.ports.PortCatalog
import com.wgnetaudit.scan.ports.PortScanTarget
import com.wgnetaudit.scan.ports.TcpScanEvent
import com.wgnetaudit.scan.ports.UdpHostResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.last
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

private fun ip(last: Int) = Ipv4Address.parse("192.168.1.$last")
private val subnet = Ipv4Cidr.parse("192.168.1.0/24")

class ScanRequestTest {
    @Test
    fun `subred grande se limita a la 24 propia`() {
        val req = ScanRequest(Ipv4Cidr.parse("10.0.0.0/16"), Ipv4Address.parse("10.0.7.9"), null, emptyList())
        assertTrue(req.isLimited)
        assertEquals(Ipv4Cidr.parse("10.0.7.0/24"), req.target)
        assertEquals(subnet, ScanRequest(subnet, ip(5), ip(1), emptyList()).target)
    }

    @Test
    fun `segmentos elegidos en una subred grande`() {
        val big = Ipv4Cidr.parse("10.0.0.0/16")
        val self = Ipv4Address.parse("10.0.7.9")
        assertEquals(Ipv4Cidr.parse("10.0.7.0/24"), ScanRequest(big, self, null, emptyList()).scope)
        val req = ScanRequest(big, self, null, emptyList(), segments = com.wgnetaudit.core.model.network.ScanSegments(4, 7))
        assertEquals("10.0.4.0 – 10.0.7.255", req.scopeLabel)
        assertEquals(1024L, req.scope.hostCount)
        assertTrue(Ipv4Address.parse("10.0.5.0") in req.scope)
        assertTrue(Ipv4Address.parse("10.0.8.1") !in req.scope)
        // La clave del historial no cambia (D-48).
        assertEquals(Ipv4Cidr.parse("10.0.7.0/24"), req.target)
        // El primer y el último segmento excluyen la red y la difusión de la subred.
        val edges = ScanRequest(big, self, null, emptyList(), segments = com.wgnetaudit.core.model.network.ScanSegments(240, 255))
        assertEquals("10.0.240.0 – 10.0.255.254", edges.scopeLabel)
        assertEquals(Ipv4Address.parse("10.0.0.1"), com.wgnetaudit.core.model.network.ScanSegments(0, 1).range(big).first)
        assertThrows<IllegalArgumentException> { com.wgnetaudit.core.model.network.ScanSegments(0, 16) }
        assertEquals(256, com.wgnetaudit.core.model.network.ScanSegments.count(big))
        assertEquals(7, com.wgnetaudit.core.model.network.ScanSegments.indexOf(big, self))
    }

    @Test
    fun `rechaza rangos publicos`() {
        assertThrows<IllegalArgumentException> {
            ScanRequest(Ipv4Cidr.parse("81.40.10.0/24"), Ipv4Address.parse("81.40.10.5"), null, emptyList())
        }
    }
}

class HostAccumulatorTest {
    @Test
    fun `incluye el propio dispositivo y el gateway desde el principio`() {
        val acc = HostAccumulator(subnet, ip(5), ip(1))
        val hosts = acc.snapshot()
        assertEquals(listOf(ip(1), ip(5)), hosts.map { it.ip })
        assertTrue(hosts[0].isGateway && hosts[0].deviceType == DeviceType.ROUTER)
        assertTrue(hosts[1].isSelf)
    }

    @Test
    fun `combina pistas de varias fuentes`() {
        val acc = HostAccumulator(subnet, ip(5), ip(1))
        assertTrue(acc.apply(DiscoveryHit.Alive(ip(20), DiscoveryMethod.ICMP, 4.0)))
        acc.apply(DiscoveryHit.Alive(ip(20), DiscoveryMethod.MDNS, 2.0))
        acc.apply(DiscoveryHit.Name(ip(20), HostName("impresora.local.", NameSource.MDNS)))
        acc.apply(DiscoveryHit.Services(ip(20), listOf(AnnouncedService("_ipp._tcp", "HP", null)), mapOf("ty" to "LaserJet")))
        acc.apply(DiscoveryHit.Services(ip(20), listOf(AnnouncedService("_ipp._tcp", "HP", 631))))
        acc.apply(DiscoveryHit.Mac(ip(20), "aa:bb:cc:dd:ee:ff", DiscoveryMethod.NETBIOS))

        val host = acc.snapshot().first { it.ip == ip(20) }
        assertEquals(setOf(DiscoveryMethod.ICMP, DiscoveryMethod.MDNS), host.methods)
        assertEquals(2.0, host.rttMs)
        assertEquals(listOf(HostName("impresora.local", NameSource.MDNS)), host.names)
        assertEquals(listOf(AnnouncedService("_ipp._tcp", "HP", 631)), host.services)
        assertEquals("aa:bb:cc:dd:ee:ff", host.mac)
        assertEquals(DeviceType.PRINTER, host.deviceType)
    }

    @Test
    fun `ignora hosts fuera del objetivo y pistas repetidas`() {
        val acc = HostAccumulator(subnet, ip(5), null)
        assertFalse(acc.apply(DiscoveryHit.Alive(Ipv4Address.parse("10.0.0.1"), DiscoveryMethod.ICMP)))
        assertTrue(acc.apply(DiscoveryHit.Alive(ip(9), DiscoveryMethod.ICMP)))
        assertFalse(acc.apply(DiscoveryHit.Alive(ip(9), DiscoveryMethod.ICMP)))
    }
}

private class FakeSources(
    private val icmpAlive: List<Int> = emptyList(),
    private val tcpAlive: List<Int> = emptyList(),
    private val passiveHits: List<DiscoveryHit> = emptyList(),
    private val nameHits: List<DiscoveryHit> = emptyList(),
    private val blockIcmp: CompletableDeferred<Unit>? = null,
) : DiscoverySources {
    var tcpPingedHosts: List<Ipv4Address> = emptyList()
    var namedHosts: List<Ipv4Address> = emptyList()
    var multicastHeld = false
    var multicastReleased = false

    override val icmpMethod = "fake"

    override fun icmp(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> = flow {
        blockIcmp?.let { it.await(); awaitCancellation() }
        icmpAlive.forEach { emit(DiscoveryHit.Alive(ip(it), DiscoveryMethod.ICMP, 1.0)) }
    }

    override fun tcpPing(hosts: List<Ipv4Address>, profile: TimingProfile, onHostDone: () -> Unit): Flow<DiscoveryHit> = flow {
        tcpPingedHosts = hosts
        hosts.forEach { _ -> onHostDone() }
        tcpAlive.forEach { emit(DiscoveryHit.Alive(ip(it), DiscoveryMethod.TCP_PING, 3.0)) }
    }

    override fun passive(scope: com.wgnetaudit.core.common.net.AddressScope, profile: TimingProfile): Flow<DiscoveryHit> = passiveHits.asFlowOrEmpty()

    override fun names(alive: List<Ipv4Address>, dnsServers: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> {
        namedHosts = alive
        return nameHits.asFlowOrEmpty()
    }

    override fun arp(scope: com.wgnetaudit.core.common.net.AddressScope): List<DiscoveryHit> = emptyList()

    override fun acquireMulticast(): AutoCloseable {
        multicastHeld = true
        return AutoCloseable { multicastReleased = true }
    }

    private fun List<DiscoveryHit>.asFlowOrEmpty(): Flow<DiscoveryHit> = if (isEmpty()) emptyFlow() else flowOf(*toTypedArray())
}

class DiscoveryOrchestratorTest {
    private val request = ScanRequest(Ipv4Cidr.parse("192.168.1.0/28"), ip(5), ip(1), emptyList())

    @Test
    fun `tcp ping solo a los que no respondieron a icmp y nombres solo a vivos`() = runTest {
        val sources = FakeSources(
            icmpAlive = listOf(2),
            tcpAlive = listOf(9),
            passiveHits = listOf(DiscoveryHit.Alive(ip(12), DiscoveryMethod.SSDP)),
            nameHits = listOf(DiscoveryHit.Name(ip(9), HostName("NAS", NameSource.NETBIOS))),
        )
        val events = DiscoveryOrchestrator(sources).run(request).toList()

        assertFalse(ip(5) in sources.tcpPingedHosts, "El propio dispositivo no se sondea")
        assertFalse(ip(2) in sources.tcpPingedHosts)
        assertTrue(ip(3) in sources.tcpPingedHosts)
        assertEquals(listOf(ip(1), ip(2), ip(9), ip(12)), sources.namedHosts.sorted())

        val hosts = events.filterIsInstance<DiscoveryEvent.HostsChanged>().last().hosts
        assertEquals(listOf(ip(1), ip(2), ip(5), ip(9), ip(12)), hosts.map { it.ip })
        assertEquals("NAS", hosts.first { it.ip == ip(9) }.displayName)
        assertEquals(DiscoveryEvent.Finished(5), events.last())
        assertEquals(1f, events.filterIsInstance<DiscoveryEvent.Progress>().last().fraction)
        assertTrue(sources.multicastHeld && sources.multicastReleased)
    }

    @Test
    fun `las comprobaciones de configuracion se guardan en el host y se pueden desactivar`() = runTest {
        var calls = 0
        fun sources() = object : DiscoverySources by FakeSources(icmpAlive = listOf(2)) {
            override fun deviceCheckCount(host: com.wgnetaudit.core.model.discovery.Host) = 1

            override fun deviceChecks(
                hosts: List<com.wgnetaudit.core.model.discovery.Host>,
                profile: TimingProfile,
                onDone: () -> Unit,
            ): Flow<Pair<Ipv4Address, com.wgnetaudit.core.model.discovery.DeviceChecks>> {
                calls++
                onDone()
                return flowOf(ip(2) to com.wgnetaudit.core.model.discovery.DeviceChecks(shellyAuthDisabled = true))
            }
        }
        val events = DiscoveryOrchestrator(sources()).run(request).toList()
        assertTrue(DiscoveryEvent.PhaseStarted(DiscoveryPhase.CHECKS) in events)
        val host = events.filterIsInstance<DiscoveryEvent.HostsChanged>().last().hosts.first { it.ip == ip(2) }
        assertEquals(true, host.checks?.shellyAuthDisabled)
        assertEquals(1, calls)

        val off = DiscoveryOrchestrator(sources()).run(request.copy(deviceChecks = false)).toList()
        assertFalse(DiscoveryEvent.PhaseStarted(DiscoveryPhase.CHECKS) in off)
        assertEquals(1, calls)
    }

    @Test
    fun `puertos tcp y udp se anaden a los hosts, router primero`() = runTest {
        var scannedOrder: List<Ipv4Address> = emptyList()
        var udpHosts: List<Ipv4Address> = emptyList()
        var snmpRequested: Boolean? = null
        val sources = object : DiscoverySources by FakeSources(icmpAlive = listOf(2)) {
            override fun tcpPorts(targets: List<PortScanTarget>, ports: List<Int>, profile: TimingProfile, onProbeDone: () -> Unit): Flow<TcpScanEvent> {
                scannedOrder = targets.map { it.ip }
                return flowOf(
                    TcpScanEvent.OpenPort(ip(1), PortObservation(80, Protocol.TCP, PortState.OPEN, 2.0, "http")),
                    TcpScanEvent.HostDone(ip(1), PortSummary(tcpScanned = ports.size, tcpClosed = ports.size - 1), abandoned = false),
                )
            }

            override fun udpProbes(hosts: List<Ipv4Address>, profile: TimingProfile, snmpPublic: Boolean): Flow<UdpHostResult> {
                udpHosts = hosts
                snmpRequested = snmpPublic
                return flowOf(UdpHostResult(ip(1), listOf(PortObservation(161, Protocol.UDP, PortState.OPEN, detail = "community public")), 7, 6))
            }
        }
        val events = DiscoveryOrchestrator(sources).run(request).toList()
        assertEquals(listOf(ip(1), ip(2), ip(5)), scannedOrder, "Router primero, el propio teléfono al final")
        assertEquals(listOf(ip(1), ip(2)), udpHosts, "UDP no se sondea a sí mismo")
        assertEquals(true, snmpRequested)
        val router = events.filterIsInstance<DiscoveryEvent.HostsChanged>().last().hosts.first { it.ip == ip(1) }
        assertEquals(listOf("80/tcp", "161/udp"), router.ports.map { it.label })
        assertEquals(PortSummary(tcpScanned = PortCatalog.quick.size, tcpClosed = PortCatalog.quick.size - 1, udpProbed = 7, udpNoResponse = 6), router.portSummary)
    }

    @Test
    fun `fases en orden`() = runTest {
        val phases = DiscoveryOrchestrator(FakeSources()).run(request).toList()
            .filterIsInstance<DiscoveryEvent.PhaseStarted>().map { it.phase }
        assertEquals(DiscoveryPhase.entries.toList(), phases)
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class ScanControllerTest {
    private val request = ScanRequest(Ipv4Cidr.parse("192.168.1.0/28"), ip(5), ip(1), emptyList())

    @Test
    fun `completa y publica hosts`() = runTest {
        val scope = TestScope(StandardTestDispatcher(testScheduler))
        val controller = ScanController(DiscoveryOrchestrator(FakeSources(icmpAlive = listOf(3))), scope, clock = { 1_000 })
        controller.start(request)
        assertEquals(ScanStatus.RUNNING, controller.state.value.status)
        scope.advanceUntilIdle()
        val state = controller.state.value
        assertEquals(ScanStatus.COMPLETED, state.status)
        assertEquals(listOf(ip(1), ip(3), ip(5)), state.hosts.map { it.ip })
        assertEquals("fake", state.icmpMethod)
        assertEquals(1f, state.progress)
        assertNull(state.error)
    }

    @Test
    fun `cada fase terminada guarda su cifra`() = runTest {
        val scope = TestScope(StandardTestDispatcher(testScheduler))
        val sources = FakeSources(
            icmpAlive = listOf(3),
            tcpAlive = listOf(9),
            nameHits = listOf(DiscoveryHit.Name(ip(9), HostName("NAS", NameSource.NETBIOS))),
        )
        val controller = ScanController(DiscoveryOrchestrator(sources), scope)
        controller.start(request)
        scope.advanceUntilIdle()
        val summaries = controller.state.value.phaseSummaries
        assertEquals(2, summaries[DiscoveryPhase.ICMP], "Router y .3; el teléfono no cuenta")
        assertEquals(1, summaries[DiscoveryPhase.TCP_PING])
        assertEquals(1, summaries[DiscoveryPhase.NAMES])
        assertEquals(0, summaries[DiscoveryPhase.VULNERABILITIES])
        assertEquals(DiscoveryPhase.entries.toSet(), summaries.keys)
    }

    @Test
    fun `cancelar libera multicast y marca cancelado`() = runTest {
        val scope = TestScope(StandardTestDispatcher(testScheduler))
        val gate = CompletableDeferred<Unit>()
        val sources = FakeSources(blockIcmp = gate)
        val controller = ScanController(DiscoveryOrchestrator(sources), scope)
        controller.state.test {
            assertEquals(ScanStatus.IDLE, awaitItem().status)
            controller.start(request)
            gate.complete(Unit)
            scope.advanceUntilIdle()
            controller.cancel()
            scope.advanceUntilIdle()
            assertEquals(ScanStatus.CANCELLED, expectMostRecentItem().status)
        }
        assertTrue(sources.multicastReleased)
    }
}
