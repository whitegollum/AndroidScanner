// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.mdns

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.Targets
import com.wgnetaudit.interact.net.DefaultUdpExchange
import com.wgnetaudit.interact.net.UdpExchange
import com.wgnetaudit.scan.discovery.codec.DnsCodec
import com.wgnetaudit.scan.discovery.codec.DnsQuestion
import com.wgnetaudit.scan.discovery.codec.DnsRData
import com.wgnetaudit.scan.discovery.codec.DnsRecord
import com.wgnetaudit.scan.discovery.codec.DnsType
import com.wgnetaudit.scan.discovery.codec.MalformedPacketException
import kotlin.random.Random

/** Una instancia de servicio DNS-SD con todo lo que anuncia. */
data class MdnsService(
    val type: String,
    val instance: String,
    val port: Int?,
    val hostname: String?,
    val txt: List<String>,
    val addresses: List<Ipv4Address>,
)

data class MdnsReport(
    val services: List<MdnsService>,
    /** Tipos anunciados que no devolvieron instancias. */
    val emptyTypes: List<String>,
    /** El equipo respondió a las consultas unicast (si no, solo hay lo que se sabía del escaneo). */
    val answered: Boolean,
)

/**
 * Consulta mDNS **unicast** al puerto 5353 del dispositivo (FR-INT-11, RFC 6762 §6.7): tipos de servicio,
 * instancias y sus registros SRV, TXT y A. Se aceptan solo respuestas del propio dispositivo.
 */
class MdnsClient(
    private val host: Ipv4Address,
    private val udp: UdpExchange = DefaultUdpExchange,
    private val windowMs: Int = 700,
) {
    init {
        Targets.requireAuditable(host)
    }

    /** [knownTypes]: tipos vistos en el escaneo, por si el equipo no lista sus servicios. */
    fun inspect(knownTypes: List<String> = emptyList(), onProgress: (Int, Int) -> Unit = { _, _ -> }): MdnsReport {
        val records = mutableListOf<DnsRecord>()
        var answered = false
        fun ask(questions: List<DnsQuestion>) {
            questions.chunked(QUESTIONS_PER_QUERY).forEach { chunk ->
                val got = exchange(chunk)
                if (got.isNotEmpty()) answered = true
                records += got
                if (records.size > MAX_RECORDS) return
            }
        }

        onProgress(0, STEPS)
        ask(listOf(DnsQuestion(SERVICES, DnsType.PTR, unicastResponse = true)))
        val types = (ptrTargets(records, SERVICES) + knownTypes.map { normalizeType(it) })
            .filter { it.endsWith("._tcp.local") || it.endsWith("._udp.local") }
            .distinct()
            .take(MAX_TYPES)

        onProgress(1, STEPS)
        ask(types.map { DnsQuestion(it, DnsType.PTR, unicastResponse = true) })
        val instances = types.associateWith { ptrTargets(records, it).take(MAX_INSTANCES_PER_TYPE) }

        onProgress(2, STEPS)
        val missing = instances.values.flatten().filter { name ->
            records.none { it.name.equals(name, ignoreCase = true) && it.type == DnsType.SRV } ||
                records.none { it.name.equals(name, ignoreCase = true) && it.type == DnsType.TXT }
        }
        ask(missing.flatMap { listOf(DnsQuestion(it, DnsType.SRV, true), DnsQuestion(it, DnsType.TXT, true)) })

        onProgress(3, STEPS)
        val hostnames = records.mapNotNull { (it.data as? DnsRData.Srv)?.target }.distinct()
        val unresolved = hostnames.filter { h -> records.none { it.name.equals(h, ignoreCase = true) && it.data is DnsRData.A } }
        ask(unresolved.map { DnsQuestion(it, DnsType.A, true) })
        onProgress(STEPS, STEPS)

        val services = instances.flatMap { (type, names) ->
            names.map { name ->
                val srv = records.firstNotNullOfOrNull { r -> (r.data as? DnsRData.Srv)?.takeIf { r.name.equals(name, ignoreCase = true) } }
                val txt = records.firstNotNullOfOrNull { r -> (r.data as? DnsRData.Txt)?.takeIf { r.name.equals(name, ignoreCase = true) } }
                val addresses = srv?.target?.let { h ->
                    records.mapNotNull { r -> (r.data as? DnsRData.A)?.address?.takeIf { r.name.equals(h, ignoreCase = true) } }.distinct()
                }.orEmpty()
                MdnsService(
                    type = type.removeSuffix(".local"),
                    instance = name.removeSuffix(".$type"),
                    port = srv?.port,
                    hostname = srv?.target,
                    txt = txt?.entries.orEmpty().filter { it.isNotEmpty() }.take(MAX_TXT),
                    addresses = addresses,
                )
            }
        }
        return MdnsReport(services, instances.filterValues { it.isEmpty() }.keys.map { it.removeSuffix(".local") }, answered)
    }

    private fun exchange(questions: List<DnsQuestion>): List<DnsRecord> {
        val id = Random.nextInt(1, 0xFFFF)
        return udp.exchange(host, PORT, DnsCodec.encodeQuery(id, questions), null, windowMs).flatMap { datagram ->
            try {
                DnsCodec.decode(datagram).takeIf { it.isResponse }?.allRecords.orEmpty()
            } catch (_: MalformedPacketException) {
                emptyList()
            }
        }
    }

    companion object {
        const val PORT = 5353
        const val SERVICES = "_services._dns-sd._udp.local"
        private const val STEPS = 4
        private const val QUESTIONS_PER_QUERY = 8
        private const val MAX_TYPES = 32
        private const val MAX_INSTANCES_PER_TYPE = 8
        private const val MAX_RECORDS = 2000
        private const val MAX_TXT = 64

        internal fun ptrTargets(records: List<DnsRecord>, name: String): List<String> =
            records.filter { it.name.equals(name, ignoreCase = true) }.mapNotNull { (it.data as? DnsRData.Ptr)?.target }.distinct()

        /** `_ipp._tcp` → `_ipp._tcp.local`; los subtipos (`_x._sub._y._tcp`) se reducen al tipo. */
        internal fun normalizeType(type: String): String {
            val t = type.trim().trimEnd('.').substringAfter("._sub.")
            return if (t.endsWith(".local")) t else "$t.local"
        }
    }
}
