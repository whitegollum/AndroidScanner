// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.AddressScope
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.scan.discovery.ArpTableReader
import com.wgnetaudit.scan.discovery.DiscoveryHit
import com.wgnetaudit.scan.discovery.DnsPtrResolver
import com.wgnetaudit.scan.discovery.IcmpSweeper
import com.wgnetaudit.scan.discovery.MdnsDiscoverer
import com.wgnetaudit.scan.discovery.MulticastLock
import com.wgnetaudit.scan.discovery.NetbiosResolver
import com.wgnetaudit.scan.discovery.SsdpDiscoverer
import com.wgnetaudit.scan.discovery.TcpPinger
import com.wgnetaudit.scan.discovery.TimingProfile
import com.wgnetaudit.scan.ports.PortScanTarget
import com.wgnetaudit.scan.ports.TcpPortScanner
import com.wgnetaudit.scan.ports.TcpScanEvent
import com.wgnetaudit.scan.ports.UdpHostResult
import com.wgnetaudit.scan.ports.UdpProbeScanner
import com.wgnetaudit.scan.fingerprint.FingerprintResult
import com.wgnetaudit.scan.fingerprint.FingerprintTarget
import com.wgnetaudit.scan.fingerprint.ServiceFingerprinter
import com.wgnetaudit.scan.fingerprint.SocketServiceConnector
import com.wgnetaudit.scan.fingerprint.TlsAnalyzer
import com.wgnetaudit.core.model.vuln.VulnerabilityReport
import com.wgnetaudit.core.model.discovery.DeviceChecks
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.intel.vulndb.VulnLookup
import com.wgnetaudit.intel.vulndb.VulnerabilityService
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.merge

/** Fuentes de pistas que usa el orquestador. Interfaz para poder sustituirlas en tests. */
interface DiscoverySources {
    /** Implementación ICMP elegida (nula si ninguna está disponible). */
    val icmpMethod: String?

    fun icmp(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit>

    fun tcpPing(hosts: List<Ipv4Address>, profile: TimingProfile, onHostDone: () -> Unit): Flow<DiscoveryHit>

    /** mDNS y SSDP: escuchan durante una ventana mientras corren los barridos activos. */
    fun passive(scope: AddressScope, profile: TimingProfile): Flow<DiscoveryHit>

    /** Resolución de nombres para los hosts ya vivos. */
    fun names(alive: List<Ipv4Address>, dnsServers: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit>

    fun arp(scope: AddressScope): List<DiscoveryHit>

    fun acquireMulticast(): AutoCloseable

    /** Escaneo TCP connect de los hosts vivos (FR-PORT-01). */
    fun tcpPorts(targets: List<PortScanTarget>, ports: List<Int>, profile: TimingProfile, onProbeDone: () -> Unit): Flow<TcpScanEvent> =
        emptyFlow()

    /** Sondas UDP específicas (FR-PORT-03, FR-PORT-06). */
    fun udpProbes(hosts: List<Ipv4Address>, profile: TimingProfile, snmpPublic: Boolean): Flow<UdpHostResult> = emptyFlow()

    /** Identificación de servicios de los puertos TCP abiertos (FR-FP-01). */
    fun fingerprint(targets: List<FingerprintTarget>, profile: TimingProfile, onDone: () -> Unit): Flow<FingerprintResult> = emptyFlow()

    /** Búsqueda de vulnerabilidades por producto/versión, una consulta por producto único (FR-VULN-01). */
    fun vulnerabilities(lookups: List<VulnLookup>, onDone: () -> Unit): Flow<Pair<VulnLookup, VulnerabilityReport>> = emptyFlow()

    /** Número de comprobaciones automáticas que se harán en el host (para el progreso). */
    fun deviceCheckCount(host: Host): Int = 0

    /** Comprobaciones automáticas de configuración (FR-INT-16). */
    fun deviceChecks(hosts: List<Host>, profile: TimingProfile, onDone: () -> Unit): Flow<Pair<Ipv4Address, DeviceChecks>> = emptyFlow()
}

/** Implementación real con los descubridores de red. */
class NetworkDiscoverySources(
    private val icmpSweepers: List<IcmpSweeper>,
    private val tcpPinger: TcpPinger = TcpPinger(),
    private val mdns: MdnsDiscoverer = MdnsDiscoverer(),
    private val ssdp: SsdpDiscoverer = SsdpDiscoverer(),
    private val netbios: NetbiosResolver = NetbiosResolver(),
    private val dnsPtr: DnsPtrResolver = DnsPtrResolver(),
    private val arpReader: ArpTableReader = ArpTableReader(),
    private val multicastLock: MulticastLock = MulticastLock.NONE,
    private val tcpPingPorts: List<Int> = TcpPinger.DEFAULT_PORTS,
    private val portScanner: TcpPortScanner = TcpPortScanner(),
    private val vulnerabilityService: VulnerabilityService? = null,
    private val deviceChecker: DeviceChecker = DeviceChecker(),
) : DiscoverySources {

    /** La autocomprobación se hace una vez, la primera vez que se necesita. */
    private val sweeper: IcmpSweeper? by lazy { icmpSweepers.firstOrNull { it.isAvailable() } }

    override val icmpMethod: String? get() = sweeper?.name

    override fun icmp(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> =
        sweeper?.sweep(hosts, profile) ?: emptyFlow()

    override fun tcpPing(hosts: List<Ipv4Address>, profile: TimingProfile, onHostDone: () -> Unit): Flow<DiscoveryHit> =
        tcpPinger.ping(hosts, tcpPingPorts, profile, onHostDone)

    override fun passive(scope: AddressScope, profile: TimingProfile): Flow<DiscoveryHit> =
        merge(mdns.browse(scope, profile.passiveWindowMs), ssdp.discover(scope, profile))

    override fun names(alive: List<Ipv4Address>, dnsServers: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> =
        merge(netbios.query(alive, profile), mdns.reverseLookup(alive, profile), dnsPtr.resolve(alive, dnsServers, profile))

    override fun arp(scope: AddressScope): List<DiscoveryHit> = arpReader.read(scope)

    override fun acquireMulticast(): AutoCloseable = multicastLock.acquire()

    override fun tcpPorts(targets: List<PortScanTarget>, ports: List<Int>, profile: TimingProfile, onProbeDone: () -> Unit): Flow<TcpScanEvent> =
        portScanner.scan(targets, ports, profile, onProbeDone)

    override fun udpProbes(hosts: List<Ipv4Address>, profile: TimingProfile, snmpPublic: Boolean): Flow<UdpHostResult> =
        UdpProbeScanner(UdpProbeScanner.defaultProbes(snmpPublic)).scan(hosts, profile)

    override fun fingerprint(targets: List<FingerprintTarget>, profile: TimingProfile, onDone: () -> Unit): Flow<FingerprintResult> {
        val timeouts = FingerprintTimeouts.of(profile)
        val fingerprinter = ServiceFingerprinter(
            connector = SocketServiceConnector(timeouts.connectMs, timeouts.readMs),
            tls = TlsAnalyzer(timeouts.connectMs, timeouts.readMs)::analyze,
            bannerWaitMs = timeouts.bannerMs,
        )
        return fingerprinter.identifyAll(targets, timeouts.concurrency, onDone)
    }

    override fun deviceCheckCount(host: Host): Int = if (host.isSelf) 0 else deviceChecker.plan(host).size

    override fun deviceChecks(hosts: List<Host>, profile: TimingProfile, onDone: () -> Unit): Flow<Pair<Ipv4Address, DeviceChecks>> =
        deviceChecker.checkAll(hosts, profile, onDone)

    /** Secuencial: NVD limita las peticiones por ventana de tiempo (FR-VULN-04). */
    override fun vulnerabilities(lookups: List<VulnLookup>, onDone: () -> Unit): Flow<Pair<VulnLookup, VulnerabilityReport>> = flow {
        val service = vulnerabilityService ?: return@flow
        for (lookup in lookups) {
            emit(lookup to service.lookup(lookup))
            onDone()
        }
    }
}

/** Tiempos y concurrencia de la identificación de servicios según el perfil (FR-PORT-04). */
internal data class FingerprintTimeouts(val connectMs: Int, val readMs: Int, val bannerMs: Int, val concurrency: Int) {
    companion object {
        fun of(profile: TimingProfile) = when (profile) {
            TimingProfile.STEALTH -> FingerprintTimeouts(3000, 4000, 3000, 4)
            TimingProfile.NORMAL -> FingerprintTimeouts(2000, 3000, 2000, 12)
            TimingProfile.AGGRESSIVE -> FingerprintTimeouts(1500, 2000, 1500, 24)
        }
    }
}
