// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.dns

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.Targets
import com.wgnetaudit.scan.discovery.codec.DnsClass
import com.wgnetaudit.scan.discovery.codec.DnsCodec
import com.wgnetaudit.scan.discovery.codec.DnsMessage
import com.wgnetaudit.scan.discovery.codec.DnsQuestion
import com.wgnetaudit.scan.discovery.codec.DnsRData
import com.wgnetaudit.scan.discovery.codec.DnsType
import com.wgnetaudit.scan.discovery.codec.MalformedPacketException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import kotlin.random.Random

/** Envía una consulta DNS por UDP y devuelve la primera respuesta con el mismo id, o nulo. */
fun interface DnsTransport {
    fun query(host: Ipv4Address, payload: ByteArray, timeoutMs: Int): ByteArray?
}

object UdpDnsTransport : DnsTransport {
    private const val PORT = 53
    private const val MAX_DATAGRAM = 4096

    override fun query(host: Ipv4Address, payload: ByteArray, timeoutMs: Int): ByteArray? {
        val target = InetAddress.getByAddress(host.toBytes())
        DatagramSocket().use { socket ->
            socket.send(DatagramPacket(payload, payload.size, target, PORT))
            val deadline = System.nanoTime() + timeoutMs * 1_000_000L
            val buf = ByteArray(MAX_DATAGRAM)
            while (true) {
                val remaining = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
                if (remaining <= 0) return null
                socket.soTimeout = remaining
                val packet = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    return null
                }
                val sameId = packet.length >= 2 && buf[0] == payload[0] && buf[1] == payload[1]
                if (packet.address == target && sameId) return buf.copyOf(packet.length)
            }
        }
    }
}

/** Producto y versión del servidor DNS deducidos de `version.bind`. */
data class DnsServerVersion(val text: String, val product: String?, val version: String?, val cpe: String?)

data class DnsRouterReport(
    val version: DnsServerVersion?,
    /** Nulo si no se pudo saber (sin salida a Internet o sin respuesta). */
    val dnssecValidates: Boolean?,
    val rebindProtected: Boolean?,
) {
    val isEmpty: Boolean get() = version == null && dnssecValidates == null && rebindProtected == null
}

/** Comprobaciones del DNS de la puerta de enlace (FR-INT-19). Solo consultas de resolución normales. */
class DnsRouterClient(
    private val host: Ipv4Address,
    private val timeoutMs: Int = 2500,
    private val transport: DnsTransport = UdpDnsTransport,
    private val random: Random = Random.Default,
) {
    init {
        Targets.requireAuditable(host)
    }

    fun inspect(): DnsRouterReport {
        val version = ask(VERSION_NAME, DnsType.TXT, DnsClass.CH, recursion = false)
            ?.takeIf { it.rcode == RCODE_OK }
            ?.answers?.firstNotNullOfOrNull { (it.data as? DnsRData.Txt)?.entries?.joinToString("")?.trim()?.takeIf(String::isNotEmpty) }
            ?.let(::parseVersion)
        // Sin salida a Internet no se puede distinguir "valida" o "filtra" de "no resuelve nada".
        val online = addresses(ask(CONTROL_NAME))?.isNotEmpty() == true
        if (!online) return DnsRouterReport(version, null, null)

        val dnssec = ask(DNSSEC_FAILED)?.let { m ->
            when {
                m.rcode == RCODE_SERVFAIL -> true
                addresses(m)?.isNotEmpty() == true -> false
                else -> null
            }
        }
        var rebind: Boolean? = null
        for (name in REBIND_NAMES) {
            val m = ask(name) ?: continue
            val ips = addresses(m) ?: continue
            rebind = when {
                REBIND_TARGET in ips -> false
                // Respuesta vacía, NXDOMAIN o REFUSED: el router ha filtrado la IP privada.
                ips.isEmpty() && m.rcode in setOf(RCODE_OK, RCODE_NXDOMAIN, RCODE_REFUSED) -> true
                else -> null
            }
            if (rebind != null) break
        }
        return DnsRouterReport(version, dnssec, rebind)
    }

    private fun ask(name: String, type: Int = DnsType.A, qclass: Int = DnsClass.IN, recursion: Boolean = true): DnsMessage? {
        val id = random.nextInt(0, 0x10000)
        val query = DnsCodec.encodeQuery(id, listOf(DnsQuestion(name, type, qclass = qclass)), recursionDesired = recursion)
        val raw = transport.query(host, query, timeoutMs) ?: return null
        return try {
            DnsCodec.decode(raw).takeIf { it.isResponse && it.id == id }
        } catch (_: MalformedPacketException) {
            null
        }
    }

    /** Direcciones A de la respuesta; nulo si es un error distinto de "no existe". */
    private fun addresses(m: DnsMessage?): List<Ipv4Address>? {
        m ?: return null
        if (m.rcode != RCODE_OK && m.rcode != RCODE_NXDOMAIN && m.rcode != RCODE_REFUSED) return null
        return m.answers.mapNotNull { (it.data as? DnsRData.A)?.address }
    }

    companion object {
        const val VERSION_NAME = "version.bind"
        const val CONTROL_NAME = "example.com"
        /** Dominio de prueba con la firma DNSSEC rota a propósito. */
        const val DNSSEC_FAILED = "dnssec-failed.org"
        /** Servicios públicos que devuelven la IP escrita en el nombre (D-52). */
        val REBIND_NAMES = listOf("10.0.0.1.nip.io", "10.0.0.1.sslip.io")
        val REBIND_TARGET: Ipv4Address = Ipv4Address.parse("10.0.0.1")

        private const val RCODE_OK = 0
        private const val RCODE_SERVFAIL = 2
        private const val RCODE_NXDOMAIN = 3
        private const val RCODE_REFUSED = 5
        private const val MAX_TEXT = 80

        private val PATTERNS = listOf(
            Regex("""(?i)^dnsmasq-([\d.]+)""") to ("dnsmasq" to "cpe:2.3:a:thekelleys:dnsmasq:%s:*:*:*:*:*:*:*"),
            Regex("""(?i)^unbound ([\d.]+)""") to ("Unbound" to "cpe:2.3:a:nlnetlabs:unbound:%s:*:*:*:*:*:*:*"),
            Regex("""(?i)^PowerDNS Recursor ([\d.]+)""") to ("PowerDNS Recursor" to "cpe:2.3:a:powerdns:recursor:%s:*:*:*:*:*:*:*"),
            Regex("""^(9\.\d+\.\d+)""") to ("BIND" to "cpe:2.3:a:isc:bind:%s:*:*:*:*:*:*:*"),
        )

        fun parseVersion(raw: String): DnsServerVersion {
            val text = raw.take(MAX_TEXT)
            for ((regex, product) in PATTERNS) {
                val v = regex.find(text)?.groupValues?.get(1)?.trimEnd('.') ?: continue
                return DnsServerVersion(text, product.first, v, product.second.format(v))
            }
            return DnsServerVersion(text, null, null, null)
        }
    }
}
