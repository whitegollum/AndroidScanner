// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.snmp

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.Targets
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/** Envía una petición y devuelve los datagramas recibidos hasta [timeoutMs]; se sustituye en los tests. */
fun interface SnmpTransport {
    /** Devuelve la primera respuesta que acepte [accept], o null si se agota el tiempo. */
    fun exchange(request: ByteArray, timeoutMs: Int, accept: (ByteArray) -> Boolean): ByteArray?
}

class UdpSnmpTransport(private val host: Ipv4Address, private val port: Int) : SnmpTransport {
    override fun exchange(request: ByteArray, timeoutMs: Int, accept: (ByteArray) -> Boolean): ByteArray? {
        DatagramSocket().use { socket ->
            val address = InetAddress.getByAddress(host.toBytes())
            socket.connect(address, port)
            socket.soTimeout = timeoutMs
            socket.send(DatagramPacket(request, request.size))
            val deadline = System.nanoTime() + timeoutMs * 1_000_000L
            val buf = ByteArray(MAX_DATAGRAM)
            while (true) {
                val left = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
                if (left <= 0) return null
                socket.soTimeout = left
                val packet = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    return null
                }
                val data = buf.copyOf(packet.length)
                if (accept(data)) return data
            }
        }
    }

    private companion object {
        const val MAX_DATAGRAM = 65_535
    }
}

/** El agente respondió con un error SNMP (p. ej. `noSuchName` o `authorizationError`). */
class SnmpErrorException(val status: Int, val index: Int) : IOException("SNMP error-status $status (índice $index)")

/** Sin respuesta: comunidad incorrecta, SNMP desactivado o el agente no contesta. */
class SnmpTimeoutException : IOException("Sin respuesta SNMP")

/**
 * Cliente SNMPv1/v2c de solo lectura (SPEC-001 FR-INT-05): `GET` y recorrido de subárboles con
 * `GETNEXT` (v1) o `GETBULK` (v2c). No hay `SET`.
 */
class SnmpClient(
    host: Ipv4Address,
    port: Int = DEFAULT_PORT,
    private val version: Int = SnmpBer.VERSION_2C,
    private val community: String = "public",
    private val timeoutMs: Int = 2_000,
    private val retries: Int = 1,
    private val transport: SnmpTransport = UdpSnmpTransport(host, port),
) {
    private var nextId = (System.nanoTime() and 0x3FFF_FFFF).toInt()

    init {
        Targets.requireAuditable(host)
        require(version == SnmpBer.VERSION_1 || version == SnmpBer.VERSION_2C)
        require(community.length <= MAX_COMMUNITY) { "Comunidad demasiado larga" }
    }

    fun get(oids: List<String>): List<VarBind> = request(SnmpBer.GET, oids).varBinds

    /**
     * Recorre el subárbol [root] hasta salir de él, llegar al final de la MIB o reunir [max] valores.
     * Se detiene si el agente devuelve OIDs que no avanzan (protección frente a bucles).
     */
    fun walk(root: String, max: Int = MAX_WALK, onProgress: (Int) -> Unit = {}): WalkResult {
        val rootArcs = SnmpBer.parseOid(root)
        val results = mutableListOf<VarBind>()
        var cursor = rootArcs.joinToString(".")
        var cursorArcs = rootArcs
        while (results.size < max) {
            val response = if (version == SnmpBer.VERSION_2C) {
                request(SnmpBer.GET_BULK, listOf(cursor), maxRepetitions = minOf(BULK, max - results.size))
            } else {
                try {
                    request(SnmpBer.GET_NEXT, listOf(cursor))
                } catch (e: SnmpErrorException) {
                    if (e.status == NO_SUCH_NAME) return WalkResult(results, truncated = false) else throw e
                }
            }
            if (response.varBinds.isEmpty()) return WalkResult(results, truncated = false)
            for (vb in response.varBinds) {
                val arcs = SnmpBer.parseOid(vb.oid)
                if (vb.value == SnmpValue.EndOfMibView || !startsWith(arcs, rootArcs)) return WalkResult(results, truncated = false)
                if (compare(arcs, cursorArcs) <= 0) throw ProtocolException("El agente devolvió OIDs desordenados")
                results += vb
                cursor = vb.oid
                cursorArcs = arcs
                onProgress(results.size)
                if (results.size >= max) break
            }
        }
        return WalkResult(results, truncated = true)
    }

    private fun request(type: Int, oids: List<String>, maxRepetitions: Int = 0): SnmpMessage {
        val id = nextId++ and 0x7FFF_FFFF
        val bytes = SnmpBer.encodeRequest(version, community, type, id, oids, maxRepetitions = maxRepetitions)
        var answer: SnmpMessage? = null
        repeat(retries + 1) {
            if (answer != null) return@repeat
            transport.exchange(bytes, timeoutMs) { data ->
                val msg = runCatching { SnmpBer.decode(data) }.getOrNull()
                if (msg != null && msg.requestId == id && msg.pduType == SnmpBer.RESPONSE) {
                    answer = msg
                    true
                } else {
                    false
                }
            }
        }
        val msg = answer ?: throw SnmpTimeoutException()
        if (msg.errorStatus != 0) throw SnmpErrorException(msg.errorStatus, msg.errorIndex)
        return msg
    }

    data class WalkResult(val values: List<VarBind>, val truncated: Boolean)

    companion object {
        const val DEFAULT_PORT = 161
        const val MAX_WALK = 1000
        private const val BULK = 25
        private const val MAX_COMMUNITY = 255
        private const val NO_SUCH_NAME = 2

        private fun startsWith(arcs: List<Long>, prefix: List<Long>) = arcs.size > prefix.size && arcs.subList(0, prefix.size) == prefix

        private fun compare(a: List<Long>, b: List<Long>): Int {
            for (i in 0 until minOf(a.size, b.size)) {
                val c = a[i].compareTo(b[i])
                if (c != 0) return c
            }
            return a.size.compareTo(b.size)
        }
    }
}
