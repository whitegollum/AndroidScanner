// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.ports

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.scan.discovery.TimingProfile
import com.wgnetaudit.scan.discovery.UdpSession
import com.wgnetaudit.scan.discovery.codec.DnsCodec
import com.wgnetaudit.scan.discovery.codec.DnsQuestion
import com.wgnetaudit.scan.discovery.codec.MalformedPacketException
import com.wgnetaudit.scan.discovery.codec.NbnsCodec
import com.wgnetaudit.scan.discovery.codec.SsdpCodec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import java.net.InetAddress
import java.util.UUID

/**
 * Sonda UDP específica de un protocolo (FR-PORT-03): solo se usan servicios cuya respuesta es
 * inequívoca. [interpret] devuelve el detalle a mostrar si el paquete es una respuesta válida.
 */
class UdpProbe(
    val port: Int,
    val service: String,
    /** Respuestas que pueden llegar desde otro puerto de origen (p. ej. SSDP). */
    val anySourcePort: Boolean = false,
    val payloads: () -> List<ByteArray>,
    val interpret: (data: ByteArray, length: Int) -> String?,
)

data class UdpHostResult(val ip: Ipv4Address, val open: List<PortObservation>, val probed: Int, val noResponse: Int)

class UdpProbeScanner(private val probes: List<UdpProbe>) {

    fun scan(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<UdpHostResult> = flow {
        if (hosts.isEmpty() || probes.isEmpty()) return@flow
        val wanted = hosts.toHashSet()
        val responses = HashMap<Ipv4Address, MutableMap<Int, String>>()
        UdpSession().use { session ->
            var sent = 0
            repeat(1 + profile.retries) {
                for (host in hosts) {
                    val address = InetAddress.getByAddress(host.toBytes())
                    for (probe in probes) {
                        if (responses[host]?.containsKey(probe.port) == true) continue
                        for (payload in probe.payloads()) {
                            session.send(payload, address, probe.port)
                            if (++sent % BURST == 0) delay((1000L * BURST / profile.packetsPerSecond).coerceAtLeast(1))
                        }
                    }
                }
                session.deadlineNanos = UdpSession.deadlineIn(profile.replyTimeoutMs.toLong())
                session.receiveWithPortUntilDeadline { source, sourcePort, data, length ->
                    if (source !in wanted) return@receiveWithPortUntilDeadline
                    val match = match(sourcePort, data, length) ?: return@receiveWithPortUntilDeadline
                    responses.getOrPut(source) { mutableMapOf() }.putIfAbsent(match.first, match.second)
                }
            }
        }
        for (host in hosts) {
            val found = responses[host].orEmpty()
            val open = probes.filter { it.port in found }.map {
                PortObservation(it.port, Protocol.UDP, PortState.OPEN, serviceHint = it.service, detail = found[it.port]?.ifBlank { null })
            }
            emit(UdpHostResult(host, open, probes.size, probes.size - open.size))
        }
    }.flowOn(Dispatchers.IO)

    private fun match(sourcePort: Int, data: ByteArray, length: Int): Pair<Int, String>? {
        probes.firstOrNull { it.port == sourcePort }?.let { probe ->
            safe { probe.interpret(data, length) }?.let { return probe.port to it }
        }
        for (probe in probes.filter { it.anySourcePort && it.port != sourcePort }) {
            safe { probe.interpret(data, length) }?.let { return probe.port to it }
        }
        return null
    }

    private inline fun safe(block: () -> String?): String? = try {
        block()
    } catch (_: MalformedPacketException) {
        null
    } catch (_: SnmpFormatException) {
        null
    } catch (_: IndexOutOfBoundsException) {
        null
    }

    companion object {
        private const val BURST = 10
        private const val MAX_DETAIL = 200

        /** Conjunto estándar de sondas (FR-PORT-03). SNMP solo si [snmpPublic] (FR-PORT-06, D-05). */
        fun defaultProbes(snmpPublic: Boolean): List<UdpProbe> = buildList {
            add(dns())
            add(ntp())
            add(netbios())
            if (snmpPublic) add(snmp())
            add(ssdp())
            add(mdns())
            add(wsDiscovery())
        }

        private fun dns() = UdpProbe(53, "domain", payloads = {
            listOf(DnsCodec.encodeQuery(DNS_ID, listOf(DnsQuestion(".", DNS_TYPE_NS)), recursionDesired = true))
        }) { data, length ->
            val msg = DnsCodec.decode(data, 0, length)
            if (msg.isResponse && msg.id == DNS_ID) "rcode=${msg.rcode}" else null
        }

        private fun ntp() = UdpProbe(123, "ntp", payloads = { listOf(ByteArray(48).also { it[0] = 0x1B }) }) { data, length ->
            val mode = data[0].toInt() and 0x07
            if (length >= 48 && (mode == 4 || mode == 5)) "stratum ${data[1].toInt() and 0xFF}" else null
        }

        private fun netbios() = UdpProbe(137, "netbios-ns", payloads = { listOf(NbnsCodec.encodeNodeStatusRequest(NBNS_ID)) }) { data, length ->
            NbnsCodec.decodeNodeStatus(data, length).workstation.orEmpty()
        }

        private fun snmp() = UdpProbe(161, "snmp", payloads = {
            listOf(
                SnmpCodec.encodeGetRequest(SnmpCodec.VERSION_1, "public", SNMP_ID),
                SnmpCodec.encodeGetRequest(SnmpCodec.VERSION_2C, "public", SNMP_ID + 1),
            )
        }) { data, length ->
            val response = SnmpCodec.decodeResponse(data, length)
            if (response.community == "public" && response.errorStatus == 0) {
                "community public · ${response.value.orEmpty()}".trimEnd(' ', '·').take(MAX_DETAIL)
            } else {
                null
            }
        }

        private fun ssdp() = UdpProbe(1900, "ssdp", anySourcePort = true, payloads = { listOf(SsdpCodec.encodeSearch(1)) }) { data, length ->
            SsdpCodec.decodeResponse(data, length)?.let { it.server.orEmpty().take(MAX_DETAIL) }
        }

        private fun mdns() = UdpProbe(5353, "mdns", payloads = {
            listOf(DnsCodec.encodeQuery(0, listOf(DnsQuestion("_services._dns-sd._udp.local", 12))))
        }) { data, length -> if (DnsCodec.decode(data, 0, length).isResponse) "" else null }

        private fun wsDiscovery() = UdpProbe(3702, "ws-discovery", anySourcePort = true, payloads = { listOf(wsdProbe()) }) { data, length ->
            val text = String(data, 0, length, Charsets.UTF_8)
            if (!text.contains("ProbeMatches")) {
                null
            } else {
                Regex("<(?:[A-Za-z0-9_]+:)?Types>([^<]{1,200})</").find(text)?.groupValues?.get(1)?.trim().orEmpty()
            }
        }

        private fun wsdProbe(): ByteArray = (
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
                "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" " +
                "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " +
                "xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">" +
                "<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>" +
                "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>" +
                "<wsa:MessageID>urn:uuid:${UUID.randomUUID()}</wsa:MessageID></soap:Header>" +
                "<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>"
            ).toByteArray(Charsets.UTF_8)

        private const val DNS_ID = 0x5747
        private const val DNS_TYPE_NS = 2
        private const val NBNS_ID = 0x4E41
        private const val SNMP_ID = 0x5741
    }
}
