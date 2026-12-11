// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.AnnouncedService
import com.wgnetaudit.core.model.discovery.DeviceChecks
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.interact.InteractionKind
import com.wgnetaudit.scan.discovery.TimingProfile
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger

class DeviceCheckerTest {
    private fun ip(n: Int) = Ipv4Address.parse("192.168.1.$n")

    private val router = Host(ip(1), isGateway = true)
    private val esp = Host(ip(5), methods = setOf(DiscoveryMethod.MDNS), services = listOf(AnnouncedService("_esphomelib._tcp", null, 6053)))
    private val phone = Host(ip(9), isSelf = true, isGateway = false, services = listOf(AnnouncedService("_esphomelib._tcp", null, 6053)))
    private val plain = Host(ip(20))

    @Test
    fun `solo se planifican comprobaciones de lectura donde aplican`() {
        val checker = DeviceChecker { _, _ -> null }
        assertEquals(listOf(InteractionKind.UPNP_IGD, InteractionKind.DNS), checker.plan(router).map { it.kind })
        // mDNS no se comprueba automáticamente: no produce hallazgos.
        assertEquals(listOf(InteractionKind.ESPHOME), checker.plan(esp).map { it.kind })
        assertTrue(checker.plan(plain).isEmpty())
    }

    @Test
    fun `combina resultados, ignora fallos y no toca el propio telefono`() = runTest {
        val done = AtomicInteger()
        val checker = DeviceChecker { i, timeout ->
            assertEquals(DeviceChecker.timeoutFor(TimingProfile.NORMAL), timeout)
            when (i.kind) {
                InteractionKind.UPNP_IGD, InteractionKind.DNS -> null // el router no respondió
                InteractionKind.ESPHOME -> DeviceChecks(esphomeEncrypted = false, esphomeVersion = "2024.6.1")
                else -> error("No se esperaba ${i.kind}")
            }
        }
        val results = checker.checkAll(listOf(router, esp, phone, plain), TimingProfile.NORMAL) { done.incrementAndGet() }.toList()
        assertEquals(listOf(ip(5) to DeviceChecks(esphomeEncrypted = false, esphomeVersion = "2024.6.1")), results)
        assertEquals(3, done.get())
    }

    @Test
    fun `impresoras y nfs se planifican por puerto o anuncio`() {
        val checker = DeviceChecker { _, _ -> null }
        val printer = Host(ip(30), services = listOf(AnnouncedService("_ipp._tcp", null, 631)))
        val nas = Host(ip(31), ports = listOf(PortObservation(2049, Protocol.TCP, PortState.OPEN), PortObservation(631, Protocol.TCP, PortState.OPEN)))
        assertEquals(listOf(InteractionKind.IPP), checker.plan(printer).map { it.kind })
        assertEquals(listOf(InteractionKind.IPP to 631, InteractionKind.NFS to 111), checker.plan(nas).map { it.kind to it.port })
    }

    @Test
    fun `la impresora y el dns aportan producto y version para buscar cves`() {
        val acc = HostAccumulator(com.wgnetaudit.core.common.net.Ipv4Cidr.parse("192.168.1.0/24"), ip(9), ip(1))
        acc.addPort(ip(1), PortObservation(53, Protocol.UDP, PortState.OPEN_FILTERED))
        acc.setChecks(ip(1), DeviceChecks(dnsVersion = "dnsmasq 2.89", dnsCpe = "cpe:2.3:a:thekelleys:dnsmasq:2.89:*:*:*:*:*:*:*"))
        val dns = acc.snapshot().first { it.ip == ip(1) }.ports.single { it.port == 53 }
        assertEquals(PortState.OPEN, dns.state)
        assertEquals("dnsmasq", dns.fingerprint?.product)
        assertEquals("2.89", dns.fingerprint?.version)

        val printer = CheckFingerprints.apply(
            Host(ip(30), ports = listOf(PortObservation(631, Protocol.TCP, PortState.OPEN))),
            DeviceChecks(ippModel = "HP M404", ippFirmware = "002_2310A"),
        )
        assertEquals("002_2310A", printer.ports.single().fingerprint?.version)
        val plan = VulnerabilityPlan.build(acc.snapshot() + printer)
        assertEquals(2, plan.lookups.size)
        assertTrue(plan.targets.values.flatten().contains(VulnTarget(ip(1), 53, Protocol.UDP)))
        assertTrue(plan.targets.values.flatten().contains(VulnTarget(ip(30), 631)))
    }
}
