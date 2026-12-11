// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform.icmp

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.scan.discovery.DiscoveryHit
import com.wgnetaudit.scan.discovery.IcmpSweeper
import com.wgnetaudit.scan.discovery.TimingProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.FileDescriptor
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import javax.inject.Inject

/**
 * ICMP Echo con "ping sockets" del kernel (`SOCK_DGRAM` + `IPPROTO_ICMP`), sin root (PLT-02, §6.2).
 *
 * Un único socket para todo el barrido: una corrutina envía a ritmo controlado y otra recibe.
 * La IP destino y el instante de envío viajan en el payload, que el host devuelve tal cual en el
 * Echo Reply; así no hace falta leer la dirección de origen del paquete.
 */
class DatagramIcmpSweeper @Inject constructor() : IcmpSweeper {
    override val name = "ping-socket"

    override fun isAvailable(): Boolean = try {
        Os.close(openSocket())
        true
    } catch (_: ErrnoException) {
        false
    }

    override fun sweep(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit.Alive> = channelFlow {
        if (hosts.isEmpty()) return@channelFlow
        withContext(Dispatchers.IO) {
            val fd = openSocket()
            try {
                val answered = ConcurrentHashMap.newKeySet<Ipv4Address>()
                val wanted = hosts.toHashSet()
                val receiveUntil = AtomicLong(Long.MAX_VALUE)

                val receiver = launch {
                    val buffer = ByteArray(BUFFER_SIZE)
                    val pollFds = arrayOf(StructPollfd().apply { this.fd = fd; events = OsConstants.POLLIN.toShort() })
                    while (isActive && System.nanoTime() < receiveUntil.get()) {
                        pollFds[0].revents = 0
                        val ready = try {
                            Os.poll(pollFds, POLL_MS)
                        } catch (_: ErrnoException) {
                            0
                        }
                        if (ready <= 0 || pollFds[0].revents.toInt() and OsConstants.POLLIN == 0) continue
                        val length = try {
                            Os.recvfrom(fd, buffer, 0, buffer.size, 0, null)
                        } catch (_: ErrnoException) {
                            continue
                        }
                        val reply = EchoPacket.parseReply(buffer, length) ?: continue
                        if (reply.target in wanted && answered.add(reply.target)) {
                            send(DiscoveryHit.Alive(reply.target, DiscoveryMethod.ICMP, (System.nanoTime() - reply.sentAtNanos) / 1_000_000.0))
                        }
                    }
                }

                var sequence = 0
                repeat(1 + profile.retries) {
                    for ((index, host) in hosts.withIndex()) {
                        if (host in answered) continue
                        val packet = EchoPacket.request(sequence++ and 0xFFFF, host, System.nanoTime())
                        try {
                            Os.sendto(fd, packet, 0, packet.size, 0, InetAddress.getByAddress(host.toBytes()), 0)
                        } catch (_: ErrnoException) {
                            // EHOSTUNREACH, ENOBUFS...: se sigue con el resto.
                        }
                        if (index % BURST == BURST - 1) delay(burstDelayMs(profile))
                    }
                    // Margen entre pasadas para que lleguen las respuestas antes de reintentar.
                    delay(profile.replyTimeoutMs.toLong())
                }
                receiveUntil.set(System.nanoTime())
                receiver.join()
            } finally {
                closeQuietly(fd)
            }
        }
    }

    private fun openSocket(): FileDescriptor = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM, OsConstants.IPPROTO_ICMP)

    private fun closeQuietly(fd: FileDescriptor) {
        try {
            Os.close(fd)
        } catch (_: ErrnoException) {
            // ya cerrado
        }
    }

    private fun burstDelayMs(profile: TimingProfile): Long = (1000L * BURST / profile.packetsPerSecond).coerceAtLeast(1)

    private companion object {
        const val BURST = 10
        const val POLL_MS = 100
        const val BUFFER_SIZE = 1500
    }
}

/** Formato del Echo Request/Reply (RFC 792) con un payload propio para correlacionar respuestas. */
internal object EchoPacket {
    private const val TYPE_ECHO_REQUEST = 8
    private const val TYPE_ECHO_REPLY = 0
    private const val HEADER = 8
    private val MAGIC = byteArrayOf('W'.code.toByte(), 'G'.code.toByte(), 'N'.code.toByte(), 'A'.code.toByte())
    private const val PAYLOAD = 4 + 4 + 8

    data class Reply(val target: Ipv4Address, val sentAtNanos: Long)

    fun request(sequence: Int, target: Ipv4Address, sentAtNanos: Long): ByteArray {
        val p = ByteArray(HEADER + PAYLOAD)
        p[0] = TYPE_ECHO_REQUEST.toByte()
        // p[4..5] identificador: lo asigna el kernel en los ping sockets.
        p[6] = (sequence ushr 8).toByte()
        p[7] = sequence.toByte()
        MAGIC.copyInto(p, HEADER)
        target.toBytes().copyInto(p, HEADER + 4)
        for (i in 0 until 8) p[HEADER + 8 + i] = (sentAtNanos ushr (56 - 8 * i)).toByte()
        val checksum = checksum(p)
        p[2] = (checksum ushr 8).toByte()
        p[3] = checksum.toByte()
        return p
    }

    fun parseReply(buf: ByteArray, length: Int): Reply? {
        if (length < HEADER + PAYLOAD || buf[0].toInt() != TYPE_ECHO_REPLY) return null
        for (i in MAGIC.indices) if (buf[HEADER + i] != MAGIC[i]) return null
        val target = Ipv4Address.fromBytes(buf.copyOfRange(HEADER + 4, HEADER + 8))
        var sent = 0L
        for (i in 0 until 8) sent = (sent shl 8) or (buf[HEADER + 8 + i].toLong() and 0xFF)
        return Reply(target, sent)
    }

    /** Suma de comprobación de Internet (RFC 1071). El kernel la recalcula, pero se envía correcta. */
    fun checksum(data: ByteArray): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < data.size) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < data.size) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv().toInt() and 0xFFFF
    }
}
