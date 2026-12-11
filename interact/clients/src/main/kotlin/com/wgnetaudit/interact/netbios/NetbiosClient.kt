// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.netbios

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.Targets
import com.wgnetaudit.interact.net.DefaultUdpExchange
import com.wgnetaudit.interact.net.UdpExchange
import com.wgnetaudit.scan.discovery.codec.NbnsCodec
import java.net.SocketTimeoutException
import kotlin.random.Random

/** Para qué sirve un nombre NetBIOS, según su sufijo y si es de grupo. */
enum class NetbiosRole {
    WORKSTATION, DOMAIN, MESSENGER, FILE_SERVER, DOMAIN_MASTER_BROWSER, DOMAIN_CONTROLLERS, MASTER_BROWSER, BROWSER_ELECTION, OTHER,
}

data class NetbiosName(val name: String, val suffix: Int, val group: Boolean, val active: Boolean, val role: NetbiosRole) {
    val suffixHex: String get() = "<%02X>".format(suffix)
}

data class NetbiosReport(val names: List<NetbiosName>, val mac: String?) {
    val computer: String? get() = names.firstOrNull { it.role == NetbiosRole.WORKSTATION }?.name
    val workgroup: String? get() = names.firstOrNull { it.role == NetbiosRole.DOMAIN }?.name
    val sharesFiles: Boolean get() = names.any { it.role == NetbiosRole.FILE_SERVER }

    /** Nombres del servicio de mensajería que no son el del equipo: suelen ser usuarios con sesión iniciada. */
    val users: List<String>
        get() = names.filter { it.role == NetbiosRole.MESSENGER && !it.name.equals(computer, ignoreCase = true) }.map { it.name }.distinct()
}

/** Consulta NetBIOS de estado de nodo (FR-INT-10): la tabla de nombres completa del equipo. */
class NetbiosClient(
    private val host: Ipv4Address,
    private val udp: UdpExchange = DefaultUdpExchange,
    private val windowMs: Int = 1500,
    private val retries: Int = 2,
) {
    init {
        Targets.requireAuditable(host)
    }

    fun query(): NetbiosReport {
        repeat(retries) {
            val id = Random.nextInt(1, 0xFFFF)
            val responses = udp.exchange(host, PORT, NbnsCodec.encodeNodeStatusRequest(id), null, windowMs)
            responses.firstNotNullOfOrNull { runCatching { parse(it) }.getOrNull()?.takeIf { r -> r.first == id }?.second }?.let { return it }
            responses.firstOrNull()?.let { return parse(it).second }
        }
        throw SocketTimeoutException("Sin respuesta NetBIOS")
    }

    companion object {
        const val PORT = 137
        private const val TYPE_NBSTAT = 0x21
        private const val MAX_NAMES = 64
        private const val NAME_LENGTH = 15
        private const val GROUP_FLAG = 0x8000
        private const val ACTIVE_FLAG = 0x0400
        private const val MAC_LENGTH = 6

        /** Respuesta NBSTAT → (identificador, informe). */
        internal fun parse(buf: ByteArray): Pair<Int, NetbiosReport> {
            val r = Reader(buf)
            val id = r.u16()
            if (r.u16() and 0x8000 == 0) throw ProtocolException("No es una respuesta NetBIOS")
            val questions = r.u16()
            val answers = r.u16()
            r.skip(4)
            repeat(questions) { r.skipName(); r.skip(4) }
            if (answers < 1) throw ProtocolException("Respuesta NetBIOS sin registros")
            r.skipName()
            if (r.u16() != TYPE_NBSTAT) throw ProtocolException("Tipo NetBIOS inesperado")
            r.skip(2 + 4)
            val end = r.pos + r.u16()
            if (end > buf.size) throw ProtocolException("Respuesta NetBIOS truncada")
            val count = r.u8()
            if (count > MAX_NAMES) throw ProtocolException("Demasiados nombres NetBIOS")
            val names = List(count) {
                val raw = r.bytes(NAME_LENGTH)
                val suffix = r.u8()
                val flags = r.u16()
                val name = raw.toString(Charsets.ISO_8859_1).trimEnd(' ', '\u0000')
                val group = flags and GROUP_FLAG != 0
                NetbiosName(printable(name), suffix, group, flags and ACTIVE_FLAG != 0, role(name, suffix, group))
            }
            val mac = if (end - r.pos >= MAC_LENGTH) {
                r.bytes(MAC_LENGTH).takeUnless { b -> b.all { it.toInt() == 0 } }?.joinToString(":") { "%02x".format(it.toInt() and 0xFF) }
            } else {
                null
            }
            return id to NetbiosReport(names, mac)
        }

        internal fun role(name: String, suffix: Int, group: Boolean): NetbiosRole = when {
            suffix == 0x01 && name.contains("MSBROWSE") -> NetbiosRole.MASTER_BROWSER
            suffix == 0x00 -> if (group) NetbiosRole.DOMAIN else NetbiosRole.WORKSTATION
            suffix == 0x03 && !group -> NetbiosRole.MESSENGER
            suffix == 0x20 && !group -> NetbiosRole.FILE_SERVER
            suffix == 0x1B && !group -> NetbiosRole.DOMAIN_MASTER_BROWSER
            suffix == 0x1C && group -> NetbiosRole.DOMAIN_CONTROLLERS
            suffix == 0x1D && !group -> NetbiosRole.MASTER_BROWSER
            suffix == 0x1E && group -> NetbiosRole.BROWSER_ELECTION
            else -> NetbiosRole.OTHER
        }

        private fun printable(s: String) = s.map { if (it.code < 0x20 || it.code == 0x7F) '·' else it }.joinToString("")
    }

    private class Reader(val buf: ByteArray) {
        var pos = 0

        fun u8(): Int {
            if (pos >= buf.size) throw ProtocolException("Respuesta NetBIOS truncada")
            return buf[pos++].toInt() and 0xFF
        }

        fun u16() = (u8() shl 8) or u8()

        fun skip(n: Int) {
            if (n < 0 || pos + n > buf.size) throw ProtocolException("Respuesta NetBIOS truncada")
            pos += n
        }

        fun bytes(n: Int): ByteArray {
            skip(n)
            return buf.copyOfRange(pos - n, pos)
        }

        fun skipName() {
            var labels = 0
            while (true) {
                val len = u8()
                if (len == 0) return
                if (len and 0xC0 == 0xC0) {
                    skip(1)
                    return
                }
                skip(len)
                if (++labels > MAX_LABELS) throw ProtocolException("Nombre NetBIOS no válido")
            }
        }

        companion object {
            const val MAX_LABELS = 64
        }
    }
}
