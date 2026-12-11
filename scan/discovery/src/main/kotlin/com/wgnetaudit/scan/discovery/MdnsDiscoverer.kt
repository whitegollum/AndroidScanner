// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.AddressScope
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.discovery.AnnouncedService
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.HostName
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.scan.discovery.codec.DnsCodec
import com.wgnetaudit.scan.discovery.codec.DnsMessage
import com.wgnetaudit.scan.discovery.codec.DnsQuestion
import com.wgnetaudit.scan.discovery.codec.DnsRData
import com.wgnetaudit.scan.discovery.codec.DnsType
import com.wgnetaudit.scan.discovery.codec.MalformedPacketException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import java.net.InetAddress

/**
 * Descubrimiento mDNS/DNS-SD (RFC 6762/6763), FR-DISC-03.
 *
 * Se envían consultas "legacy unicast" (desde un puerto efímero, no el 5353): los respondedores
 * contestan por unicast a ese puerto, así que no hace falta unirse al grupo multicast.
 */
class MdnsDiscoverer {

    /** Busca servicios anunciados durante [windowMs] (ampliable una vez si aparecen tipos nuevos). */
    fun browse(scope: AddressScope, windowMs: Long): Flow<DiscoveryHit> = flow {
        UdpSession().use { session ->
            val queried = mutableSetOf<String>()
            var extended = false

            fun query(types: Collection<String>) {
                types.filter { queried.add(it) }.chunked(QUESTIONS_PER_PACKET).forEach { chunk ->
                    val packet = DnsCodec.encodeQuery(0, chunk.map { DnsQuestion(it, DnsType.PTR, unicastResponse = true) })
                    session.send(packet, GROUP, PORT)
                }
            }

            query(listOf(SERVICES_META) + COMMON_SERVICE_TYPES)
            session.deadlineNanos = UdpSession.deadlineIn(windowMs)

            session.receiveUntilDeadline { source, data, length ->
                if (source !in scope) return@receiveUntilDeadline
                val message = decodeResponse(data, length) ?: return@receiveUntilDeadline
                val parsed = interpret(source, message, scope)
                parsed.hits.forEach { emit(it) }
                val newTypes = parsed.discoveredTypes - queried
                if (newTypes.isNotEmpty()) {
                    query(newTypes)
                    if (!extended) {
                        extended = true
                        session.deadlineNanos = maxOf(session.deadlineNanos, UdpSession.deadlineIn(windowMs / 2))
                    }
                }
            }
        }
    }.flowOn(Dispatchers.IO)

    /** Resolución inversa por mDNS (`x.x.x.x.in-addr.arpa PTR`): muchos equipos Apple y Linux responden. */
    fun reverseLookup(ips: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> = flow {
        if (ips.isEmpty()) return@flow
        UdpSession().use { session ->
            val byName = ips.associateBy { DnsCodec.reverseName(it) }
            for ((index, ip) in ips.withIndex()) {
                val packet = DnsCodec.encodeQuery(0, listOf(DnsQuestion(DnsCodec.reverseName(ip), DnsType.PTR, unicastResponse = true)))
                session.send(packet, GROUP, PORT)
                if (index % BURST == BURST - 1) delay(burstDelayMs(profile))
            }
            session.deadlineNanos = UdpSession.deadlineIn(profile.replyTimeoutMs.toLong() * 2)
            session.receiveUntilDeadline { _, data, length ->
                val message = decodeResponse(data, length) ?: return@receiveUntilDeadline
                for (record in message.allRecords) {
                    val ip = byName[record.name.lowercase()] ?: continue
                    val target = (record.data as? DnsRData.Ptr)?.target?.takeIf { it.isNotBlank() } ?: continue
                    emit(DiscoveryHit.Name(ip, HostName(target, NameSource.MDNS)))
                }
            }
        }
    }.flowOn(Dispatchers.IO)

    private fun decodeResponse(data: ByteArray, length: Int): DnsMessage? = try {
        DnsCodec.decode(data, 0, length).takeIf { it.isResponse }
    } catch (_: MalformedPacketException) {
        null
    }

    internal data class Interpretation(val hits: List<DiscoveryHit>, val discoveredTypes: Set<String>)

    internal companion object {
        val GROUP: InetAddress = InetAddress.getByAddress(byteArrayOf(224.toByte(), 0, 0, 251.toByte()))
        const val PORT = 5353
        const val SERVICES_META = "_services._dns-sd._udp.local"
        private const val QUESTIONS_PER_PACKET = 12
        private const val BURST = 10
        private const val MAX_TXT_VALUE = 128

        /** Tipos frecuentes en casa; se consultan directamente por si el equipo no responde a la meta-consulta. */
        val COMMON_SERVICE_TYPES = listOf(
            "_http._tcp.local", "_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local",
            "_googlecast._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_hap._tcp.local",
            "_smb._tcp.local", "_ssh._tcp.local", "_spotify-connect._tcp.local", "_companion-link._tcp.local",
            "_device-info._tcp.local", "_workstation._tcp.local", "_rtsp._tcp.local", "_matter._tcp.local",
            "_androidtvremote2._tcp.local", "_sonos._tcp.local", "_homekit._tcp.local", "_afpovertcp._tcp.local",
        )

        /** Claves TXT con información de fabricante/modelo; el resto se descarta. */
        private val TXT_KEYS = setOf("md", "model", "ty", "fn", "manufacturer", "usb_MFG", "usb_MDL", "am", "rpMd", "product")

        fun burstDelayMs(profile: TimingProfile): Long = (1000L * BURST / profile.packetsPerSecond).coerceAtLeast(1)

        /** Convierte una respuesta mDNS en pistas para el host que la envía. */
        fun interpret(source: Ipv4Address, message: DnsMessage, scope: AddressScope): Interpretation {
            val records = message.allRecords
            val hits = mutableListOf<DiscoveryHit>(DiscoveryHit.Alive(source, DiscoveryMethod.MDNS))
            val types = mutableSetOf<String>()

            val srvByInstance = records.mapNotNull { r -> (r.data as? DnsRData.Srv)?.let { r.name.lowercase() to it } }.toMap()
            val services = mutableListOf<AnnouncedService>()
            val txt = mutableMapOf<String, String>()

            for (record in records) {
                val data = record.data
                when {
                    data is DnsRData.Ptr && record.name.equals(SERVICES_META, ignoreCase = true) ->
                        types += data.target
                    data is DnsRData.Ptr && isServiceType(record.name) -> {
                        val type = record.name.removeSuffix(".local").removeSuffix(".")
                        val instance = data.target.removeSuffix(".${record.name}").takeIf { it != data.target }
                        val port = srvByInstance[data.target.lowercase()]?.port
                        services += AnnouncedService(type, instance, port)
                    }
                    data is DnsRData.Txt -> data.keyValues()
                        .filterKeys { it in TXT_KEYS }
                        .forEach { (k, v) -> cleanTxtValue(v)?.let { txt.putIfAbsent(k, it) } }
                    data is DnsRData.A && data.address in scope && record.name.endsWith(".local", ignoreCase = true) -> {
                        hits += DiscoveryHit.Name(data.address, HostName(record.name, NameSource.MDNS))
                        if (data.address != source) hits += DiscoveryHit.Alive(data.address, DiscoveryMethod.MDNS)
                    }
                }
            }
            if (services.isNotEmpty() || txt.isNotEmpty()) {
                hits += DiscoveryHit.Services(source, services.distinct(), txt)
            }
            return Interpretation(hits, types)
        }

        /**
         * `_device-info` añade sufijos de presentación tras `@` (p. ej. `MacPro7,1@ECOLOR=226,226,224`,
         * que TrueNAS y Samba usan para elegir el icono en el Finder). Se descartan.
         */
        internal fun cleanTxtValue(value: String): String? =
            value.substringBefore('@').trim().take(MAX_TXT_VALUE).ifBlank { null }

        private fun isServiceType(name: String): Boolean {
            val n = name.lowercase()
            return n.startsWith("_") && (n.endsWith("._tcp.local") || n.endsWith("._udp.local"))
        }
    }
}
