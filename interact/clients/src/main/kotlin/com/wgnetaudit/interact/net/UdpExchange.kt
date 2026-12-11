// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.net

import com.wgnetaudit.core.common.net.Ipv4Address
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * Envía una petición UDP al host (y opcionalmente a un grupo multicast) y devuelve las respuestas que
 * llegan **del host** durante la ventana indicada (SSDP, WS-Discovery). Se sustituye en los tests.
 */
fun interface UdpExchange {
    fun exchange(host: Ipv4Address, port: Int, payload: ByteArray, multicastGroup: String?, windowMs: Int): List<ByteArray>
}

object DefaultUdpExchange : UdpExchange {
    private const val MAX_DATAGRAM = 65_507
    private const val MAX_RESPONSES = 16
    private const val POLL_MS = 250

    override fun exchange(host: Ipv4Address, port: Int, payload: ByteArray, multicastGroup: String?, windowMs: Int): List<ByteArray> {
        val target = InetAddress.getByAddress(host.toBytes())
        DatagramSocket().use { socket ->
            socket.send(DatagramPacket(payload, payload.size, target, port))
            if (multicastGroup != null) {
                try {
                    socket.send(DatagramPacket(payload, payload.size, InetAddress.getByName(multicastGroup), port))
                } catch (_: IOException) {
                    // Sin ruta multicast: basta con la petición unicast.
                }
            }
            val responses = mutableListOf<ByteArray>()
            val deadline = System.nanoTime() + windowMs * 1_000_000L
            val buf = ByteArray(MAX_DATAGRAM)
            while (responses.size < MAX_RESPONSES) {
                val remaining = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
                if (remaining <= 0) break
                socket.soTimeout = remaining.coerceAtMost(POLL_MS).coerceAtLeast(1)
                val packet = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    continue
                }
                if (packet.address == target) responses += packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
            }
            return responses
        }
    }
}
