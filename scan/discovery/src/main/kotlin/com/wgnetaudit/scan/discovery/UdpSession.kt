// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * Socket UDP efímero con bucle de recepción hasta una fecha límite, cancelable.
 * Debe llamarse desde un hilo de I/O.
 */
class UdpSession(bufferSize: Int = 9_000) : AutoCloseable {
    val socket = DatagramSocket().apply { soTimeout = POLL_MS }
    private val buffer = ByteArray(bufferSize)

    fun send(payload: ByteArray, address: InetAddress, port: Int) {
        try {
            socket.send(DatagramPacket(payload, payload.size, address, port))
        } catch (_: java.io.IOException) {
            // Un envío fallido (p. ej. host inalcanzable) no aborta el barrido.
        }
    }

    /** Fecha límite de recepción (reloj `System.nanoTime`); se puede alargar mientras se recibe. */
    var deadlineNanos: Long = 0

    /** Recibe paquetes hasta [deadlineNanos]. */
    suspend fun receiveUntilDeadline(onPacket: suspend (source: Ipv4Address, data: ByteArray, length: Int) -> Unit) =
        receiveWithPortUntilDeadline { source, _, data, length -> onPacket(source, data, length) }

    /** Como [receiveUntilDeadline], incluyendo el puerto de origen del paquete. */
    suspend fun receiveWithPortUntilDeadline(
        onPacket: suspend (source: Ipv4Address, sourcePort: Int, data: ByteArray, length: Int) -> Unit,
    ) {
        while (System.nanoTime() < deadlineNanos) {
            currentCoroutineContext().ensureActive()
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                socket.receive(packet)
            } catch (_: SocketTimeoutException) {
                continue
            }
            val source = packet.address as? Inet4Address ?: continue
            onPacket(Ipv4Address.fromBytes(source.address), packet.port, packet.data, packet.length)
        }
    }

    override fun close() = socket.close()

    companion object {
        private const val POLL_MS = 150

        fun deadlineIn(millis: Long): Long = System.nanoTime() + millis * 1_000_000
    }
}
