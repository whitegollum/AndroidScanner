// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.rpc

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import kotlin.random.Random

/** Programa registrado en rpcbind. */
data class RpcProgram(val program: Int, val version: Int, val protocol: String, val port: Int) {
    val name: String get() = NAMES[program] ?: program.toString()

    override fun toString() = "$name v$version/$protocol $port"

    companion object {
        val NAMES = mapOf(
            100000 to "rpcbind", 100003 to "nfs", 100005 to "mountd", 100021 to "nlockmgr", 100024 to "status",
            100011 to "rquotad", 100227 to "nfs_acl", 100004 to "ypserv", 100007 to "ypbind", 100009 to "yppasswdd",
        )
    }
}

data class NfsExport(val path: String, val clients: List<String>)

data class NfsReport(val programs: List<RpcProgram>, val exports: List<NfsExport>?)

/** Lector XDR (RFC 4506) acotado: cada cadena y cada lista tienen límite. */
internal class XdrReader(private val buf: ByteArray) {
    private var pos = 0

    fun int(): Int {
        if (pos + 4 > buf.size) throw ProtocolException("Respuesta RPC truncada")
        val v = ((buf[pos].toInt() and 0xFF) shl 24) or ((buf[pos + 1].toInt() and 0xFF) shl 16) or
            ((buf[pos + 2].toInt() and 0xFF) shl 8) or (buf[pos + 3].toInt() and 0xFF)
        pos += 4
        return v
    }

    fun bool(): Boolean = int() != 0

    fun opaque(max: Int): ByteArray {
        val len = int()
        if (len < 0 || len > max) throw ProtocolException("Campo RPC demasiado largo")
        val padded = (len + 3) and 3.inv()
        if (pos + padded > buf.size) throw ProtocolException("Respuesta RPC truncada")
        return buf.copyOfRange(pos, pos + len).also { pos += padded }
    }

    fun string(max: Int): String = opaque(max).toString(Charsets.UTF_8)
}

/**
 * rpcbind y NFS (FR-INT-20): lista de programas RPC y recursos exportados por `mountd`. ONC RPC v2 sobre
 * TCP con credencial `AUTH_NONE`; solo se piden listas, nunca se monta nada.
 */
class NfsClient(
    private val host: Ipv4Address,
    private val timeoutMs: Int = 4000,
    private val sockets: SocketFactory = DefaultSocketFactory,
    private val random: Random = Random.Default,
) {
    init {
        Targets.requireAuditable(host)
    }

    fun inspect(rpcbindPort: Int = RPCBIND_PORT): NfsReport {
        val programs = call(rpcbindPort, PMAP_PROG, PMAP_VERS, PMAPPROC_DUMP) { r ->
            buildList {
                while (r.bool()) {
                    if (size >= MAX_ENTRIES) throw ProtocolException("Demasiados programas RPC")
                    val program = r.int()
                    val version = r.int()
                    val protocol = when (r.int()) {
                        IPPROTO_TCP -> "tcp"
                        IPPROTO_UDP -> "udp"
                        else -> "?"
                    }
                    add(RpcProgram(program, version, protocol, r.int()))
                }
            }
        }.distinct()
        val mountd = programs.filter { it.program == MOUNT_PROG && it.protocol == "tcp" && it.port in 1..65535 }
            .maxByOrNull { if (it.version == MOUNT_V3) Int.MAX_VALUE else it.version }
        val exports = mountd?.let { m ->
            call(m.port, MOUNT_PROG, m.version, MOUNTPROC_EXPORT) { r ->
                buildList {
                    while (r.bool()) {
                        if (size >= MAX_ENTRIES) throw ProtocolException("Demasiados recursos NFS")
                        val path = r.string(MAX_NAME)
                        val clients = buildList {
                            while (r.bool()) {
                                val name = r.string(MAX_NAME)
                                if (size < MAX_CLIENTS) add(name)
                            }
                        }
                        add(NfsExport(path, clients))
                    }
                }
            }
        }
        return NfsReport(programs, exports)
    }

    private fun <T> call(port: Int, program: Int, version: Int, procedure: Int, parse: (XdrReader) -> T): T {
        val xid = random.nextInt()
        val body = ByteArrayOutputStream().apply {
            int(xid)
            int(MSG_CALL)
            int(RPC_VERSION)
            int(program)
            int(version)
            int(procedure)
            int(AUTH_NONE)
            int(0)
            int(AUTH_NONE)
            int(0)
        }.toByteArray()
        sockets.connect(host, port, timeoutMs).use { socket ->
            val out = socket.getOutputStream()
            out.write(recordMark(body.size, last = true))
            out.write(body)
            out.flush()
            val r = XdrReader(readRecord(socket.getInputStream()))
            if (r.int() != xid) throw ProtocolException("Respuesta RPC de otra petición")
            if (r.int() != MSG_REPLY) throw ProtocolException("No es una respuesta RPC")
            if (r.int() != REPLY_ACCEPTED) throw ProtocolException("Petición RPC rechazada")
            r.int() // verificador: tipo
            r.opaque(MAX_AUTH) // verificador: cuerpo
            val status = r.int()
            if (status != ACCEPT_SUCCESS) throw ProtocolException("El servicio RPC respondió con error $status")
            return parse(r)
        }
    }

    companion object {
        const val RPCBIND_PORT = 111
        private const val PMAP_PROG = 100000
        private const val PMAP_VERS = 2
        private const val PMAPPROC_DUMP = 4
        private const val MOUNT_PROG = 100005
        private const val MOUNT_V3 = 3
        private const val MOUNTPROC_EXPORT = 5
        private const val RPC_VERSION = 2
        private const val MSG_CALL = 0
        private const val MSG_REPLY = 1
        private const val REPLY_ACCEPTED = 0
        private const val ACCEPT_SUCCESS = 0
        private const val AUTH_NONE = 0
        private const val IPPROTO_TCP = 6
        private const val IPPROTO_UDP = 17
        private const val MAX_ENTRIES = 64
        private const val MAX_CLIENTS = 16
        private const val MAX_NAME = 255
        private const val MAX_AUTH = 400
        private const val MAX_RECORD = 65_536
        private const val LAST_FRAGMENT = 0x80000000.toInt()

        internal fun recordMark(length: Int, last: Boolean): ByteArray {
            val v = length or if (last) LAST_FRAGMENT else 0
            return byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
        }

        /** Junta los fragmentos de un registro RPC (RFC 5531 §11) sin pasar de [MAX_RECORD]. */
        internal fun readRecord(input: InputStream): ByteArray {
            val data = DataInputStream(input)
            val out = ByteArrayOutputStream()
            try {
                while (true) {
                    val mark = data.readInt()
                    val length = mark and LAST_FRAGMENT.inv()
                    if (out.size() + length > MAX_RECORD) throw ProtocolException("Respuesta RPC demasiado grande")
                    val chunk = ByteArray(length)
                    data.readFully(chunk)
                    out.write(chunk)
                    if (mark and LAST_FRAGMENT != 0) return out.toByteArray()
                }
            } catch (_: EOFException) {
                throw ProtocolException("Respuesta RPC truncada")
            }
        }

        private fun ByteArrayOutputStream.int(v: Int) {
            write(v ushr 24)
            write(v ushr 16)
            write(v ushr 8)
            write(v)
        }
    }
}
