// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.DeviceChecks
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.UpnpMappingObservation
import com.wgnetaudit.interact.Interaction
import com.wgnetaudit.interact.InteractionKind
import com.wgnetaudit.interact.InteractiveServices
import com.wgnetaudit.interact.dns.DnsRouterClient
import com.wgnetaudit.interact.ipp.IppClient
import com.wgnetaudit.interact.rpc.NfsClient
import com.wgnetaudit.core.model.discovery.NfsExportObservation
import com.wgnetaudit.interact.iot.CastClient
import com.wgnetaudit.interact.iot.EsphomeClient
import com.wgnetaudit.interact.iot.ShellyClient
import com.wgnetaudit.interact.netbios.NetbiosClient
import com.wgnetaudit.interact.onvif.OnvifClient
import com.wgnetaudit.interact.upnp.IgdClient
import com.wgnetaudit.scan.discovery.TimingProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.IOException

/**
 * Comprobaciones automáticas de configuración (SPEC-001 FR-INT-16, D-49): ejecuta los clientes que solo
 * leen y no usan credenciales contra los dispositivos donde aplican. Un fallo o un silencio no deja rastro.
 */
class DeviceChecker(private val run: (Interaction, Int) -> DeviceChecks? = ::check) {

    /** Kinds que se comprueban automáticamente, en el orden en que se lanzan. */
    fun plan(host: Host): List<Interaction> = InteractiveServices.forDevice(host).filter { i ->
        when (i.kind) {
            InteractionKind.UPNP_IGD -> host.isGateway
            InteractionKind.SHELLY, InteractionKind.ESPHOME, InteractionKind.ONVIF, InteractionKind.CAST -> true
            InteractionKind.NETBIOS -> true
            else -> false
        }
    } + InteractiveServices.forChecks(host)

    fun checkAll(hosts: List<Host>, profile: TimingProfile, onDone: () -> Unit): Flow<Pair<Ipv4Address, DeviceChecks>> = channelFlow {
        val timeout = timeoutFor(profile)
        val permits = Semaphore(concurrencyFor(profile))
        hosts.filter { !it.isSelf }.forEach { host ->
            val plan = plan(host)
            if (plan.isEmpty()) return@forEach
            launch(Dispatchers.IO) {
                val results = coroutineScope {
                    plan.map { interaction ->
                        async { permits.withPermit { run(interaction, timeout) }.also { onDone() } }
                    }.awaitAll()
                }
                val merged = results.filterNotNull().fold(DeviceChecks()) { acc, c -> acc.merge(c) }
                if (!merged.isEmpty) send(host.ip to merged)
            }
        }
    }

    companion object {
        fun timeoutFor(profile: TimingProfile) = when (profile) {
            TimingProfile.STEALTH -> 5000
            TimingProfile.NORMAL -> 3500
            TimingProfile.AGGRESSIVE -> 2500
        }

        fun concurrencyFor(profile: TimingProfile) = when (profile) {
            TimingProfile.STEALTH -> 2
            TimingProfile.NORMAL -> 6
            TimingProfile.AGGRESSIVE -> 12
        }

        /** Una comprobación; nula si el dispositivo no responde o la respuesta no se entiende. */
        fun check(i: Interaction, timeoutMs: Int): DeviceChecks? = try {
            when (i.kind) {
                InteractionKind.UPNP_IGD -> IgdClient(i.host, timeoutMs).inspect()?.let { report ->
                    DeviceChecks(
                        upnpMappings = report.mappings.map {
                            UpnpMappingObservation(
                                protocol = it.protocol,
                                externalPort = it.externalPort,
                                internalClient = it.internalClient,
                                internalPort = it.internalPort,
                                description = it.description?.take(MAX_TEXT),
                                permanent = it.permanent,
                                sensitive = it.sensitive,
                                enabled = it.enabled,
                            )
                        },
                    )
                }
                InteractionKind.SHELLY -> ShellyClient(i.host, i.port, timeoutMs).info().let { r ->
                    DeviceChecks(
                        shellyAuthDisabled = r.authDisabled,
                        shellyModel = r.highlights.firstOrNull { it.first == "model" || it.first == "product" }?.second?.take(MAX_TEXT),
                    )
                }
                InteractionKind.ESPHOME -> EsphomeClient(i.host, i.port, timeoutMs).info().let { r ->
                    DeviceChecks(esphomeEncrypted = r.encrypted, esphomeVersion = r.esphomeVersion?.take(MAX_TEXT))
                }
                InteractionKind.ONVIF -> OnvifClient(i.host, i.port, timeoutMs).inspect(null).let { r ->
                    DeviceChecks(onvifOpenInfo = r.infoWithoutCredentials, onvifModel = r.info?.let { listOfNotNull(it.manufacturer, it.model).joinToString(" ") }?.take(MAX_TEXT))
                }
                InteractionKind.NETBIOS -> NetbiosClient(i.host, windowMs = timeoutMs / 2).query().let { r ->
                    DeviceChecks(netbiosUsers = r.users.take(MAX_USERS))
                }
                InteractionKind.CAST -> CastClient(i.host, i.port, timeoutMs).info().highlights.toMap().let { h ->
                    DeviceChecks(castName = h["name"]?.take(MAX_TEXT), castSsid = h["ssid"]?.take(MAX_TEXT))
                }
                InteractionKind.IPP -> IppClient(i.host, i.port, timeoutMs).info()?.let { r ->
                    DeviceChecks(ippModel = r.makeAndModel, ippFirmware = r.firmware, ippName = r.name, ippSecure = r.secure)
                }
                InteractionKind.DNS -> DnsRouterClient(i.host, timeoutMs.coerceAtMost(DNS_TIMEOUT)).inspect().takeUnless { it.isEmpty }?.let { r ->
                    DeviceChecks(
                        dnsVersion = r.version?.let { v -> listOfNotNull(v.product, v.version).joinToString(" ").ifBlank { v.text } },
                        dnsDnssecValidates = r.dnssecValidates,
                        dnsRebindProtected = r.rebindProtected,
                        dnsCpe = r.version?.cpe,
                    )
                }
                InteractionKind.NFS -> NfsClient(i.host, timeoutMs).inspect(i.port).let { r ->
                    DeviceChecks(
                        rpcPrograms = r.programs.map { it.toString() }.take(MAX_PROGRAMS),
                        nfsExports = r.exports?.map { e -> NfsExportObservation(e.path.take(MAX_TEXT), e.clients.map { it.take(MAX_TEXT) }) },
                    )
                }
                else -> null
            }
        } catch (_: IOException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }

        private const val MAX_TEXT = 120
        private const val MAX_USERS = 8
        private const val MAX_PROGRAMS = 32
        private const val DNS_TIMEOUT = 2500
    }
}
