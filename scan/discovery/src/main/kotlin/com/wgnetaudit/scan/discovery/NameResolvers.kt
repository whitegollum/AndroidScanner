// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.AddressRanges
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.AddressScope
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.HostName
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.scan.discovery.codec.DnsCodec
import com.wgnetaudit.scan.discovery.codec.DnsQuestion
import com.wgnetaudit.scan.discovery.codec.DnsRData
import com.wgnetaudit.scan.discovery.codec.DnsType
import com.wgnetaudit.scan.discovery.codec.MalformedPacketException
import com.wgnetaudit.scan.discovery.codec.NbnsCodec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import java.io.File
import java.net.InetAddress

/** NetBIOS Node Status (UDP 137) a cada host: nombre de equipo, grupo de trabajo y a veces la MAC. */
class NetbiosResolver {
    fun query(ips: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> = flow {
        if (ips.isEmpty()) return@flow
        UdpSession().use { session ->
            val idToIp = HashMap<Int, Ipv4Address>()
            for ((index, ip) in ips.withIndex()) {
                val id = index and 0xFFFF
                idToIp[id] = ip
                session.send(NbnsCodec.encodeNodeStatusRequest(id), InetAddress.getByAddress(ip.toBytes()), PORT)
                if (index % BURST == BURST - 1) delay(MdnsDiscoverer.burstDelayMs(profile))
            }
            session.deadlineNanos = UdpSession.deadlineIn(profile.replyTimeoutMs.toLong() * 2)
            session.receiveUntilDeadline { source, data, length ->
                val status = try {
                    NbnsCodec.decodeNodeStatus(data, length)
                } catch (_: MalformedPacketException) {
                    return@receiveUntilDeadline
                }
                if (idToIp[status.transactionId] != source) return@receiveUntilDeadline
                emit(DiscoveryHit.Alive(source, DiscoveryMethod.NETBIOS))
                emit(DiscoveryHit.Netbios(source, status.workstation, status.group))
                status.workstation?.let { emit(DiscoveryHit.Name(source, HostName(it, NameSource.NETBIOS))) }
                status.mac?.let { emit(DiscoveryHit.Mac(source, it, DiscoveryMethod.NETBIOS)) }
            }
        }
    }.flowOn(Dispatchers.IO)

    private companion object {
        const val PORT = 137
        const val BURST = 10
    }
}

/**
 * Resolución inversa PTR contra el DNS de la red (FR-DISC-03).
 * Solo se consulta a servidores DNS con dirección privada: preguntar a un DNS público por IPs internas
 * filtraría la topología de la red a un tercero (ETH-04).
 */
class DnsPtrResolver {
    fun resolve(ips: List<Ipv4Address>, dnsServers: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> = flow {
        val server = dnsServers.firstOrNull { AddressRanges.isAuditable(it) } ?: return@flow
        if (ips.isEmpty()) return@flow
        val serverAddress = InetAddress.getByAddress(server.toBytes())
        UdpSession().use { session ->
            val idToIp = HashMap<Int, Ipv4Address>()
            for ((index, ip) in ips.withIndex()) {
                val id = (index + 1) and 0xFFFF
                idToIp[id] = ip
                val query = DnsCodec.encodeQuery(id, listOf(DnsQuestion(DnsCodec.reverseName(ip), DnsType.PTR)), recursionDesired = true)
                session.send(query, serverAddress, PORT)
                if (index % BURST == BURST - 1) delay(MdnsDiscoverer.burstDelayMs(profile))
            }
            session.deadlineNanos = UdpSession.deadlineIn(profile.replyTimeoutMs.toLong() * 2)
            session.receiveUntilDeadline { source, data, length ->
                if (source != server) return@receiveUntilDeadline
                val message = try {
                    DnsCodec.decode(data, 0, length)
                } catch (_: MalformedPacketException) {
                    return@receiveUntilDeadline
                }
                val ip = idToIp[message.id] ?: return@receiveUntilDeadline
                message.answers.mapNotNull { (it.data as? DnsRData.Ptr)?.target?.trimEnd('.') }
                    .filter { it.isNotBlank() }
                    .distinct()
                    .forEach { emit(DiscoveryHit.Name(ip, HostName(it, NameSource.DNS_PTR))) }
            }
        }
    }.flowOn(Dispatchers.IO)

    private companion object {
        const val PORT = 53
        const val BURST = 10
    }
}

/**
 * Lectura oportunista de la tabla ARP del kernel. Desde Android 10 las apps no tienen acceso
 * (PLT-03), así que normalmente devuelve una lista vacía; nunca se depende de ella.
 */
class ArpTableReader(private val file: File = File("/proc/net/arp")) {
    fun read(scope: AddressScope): List<DiscoveryHit.Mac> = try {
        file.readLines().drop(1).mapNotNull { line ->
            val cols = line.trim().split(Regex("\\s+"))
            if (cols.size < 4) return@mapNotNull null
            val ip = Ipv4Address.parseOrNull(cols[0]) ?: return@mapNotNull null
            val flags = cols[2].removePrefix("0x").toIntOrNull(16) ?: 0
            val mac = cols[3].lowercase()
            if (ip !in scope || flags and ATF_COMPLETE == 0 || mac == "00:00:00:00:00:00") return@mapNotNull null
            DiscoveryHit.Mac(ip, mac, DiscoveryMethod.ARP_OPPORTUNISTIC)
        }
    } catch (_: Exception) {
        emptyList()
    }

    private companion object {
        const val ATF_COMPLETE = 0x02
    }
}
