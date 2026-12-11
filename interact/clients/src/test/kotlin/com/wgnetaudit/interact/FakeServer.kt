// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.common.net.Ipv4Address
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/** Dirección LAN ficticia usada como destino; [LoopbackSockets] la redirige a 127.0.0.1. */
val LAN_HOST: Ipv4Address = Ipv4Address.parse("192.168.1.10")

/** Conecta al puerto pedido en 127.0.0.1, ignorando la IP de destino (que debe ser de la LAN). */
object LoopbackSockets : SocketFactory {
    override fun connect(host: Ipv4Address, port: Int, timeoutMs: Int): Socket =
        Socket(InetAddress.getLoopbackAddress(), port).apply { soTimeout = timeoutMs }
}

/** Conexión de texto con el cliente, vista desde el servidor falso. */
class ServerConn(val socket: Socket) {
    val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8))
    val writer = PrintWriter(socket.getOutputStream(), true)
    val received = mutableListOf<String>()

    fun send(line: String) {
        writer.print("$line\r\n")
        writer.flush()
    }

    fun expect(prefix: String): String {
        val line = reader.readLine() ?: error("El cliente cerró la conexión esperando $prefix")
        received += line
        check(line.startsWith(prefix)) { "Se esperaba '$prefix' y llegó '$line'" }
        return line
    }
}

/** Servidor TCP de una sola conexión que ejecuta [script] en otro hilo. */
class FakeServer(script: (ServerConn) -> Unit) : AutoCloseable {
    private val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort
    private val failure = AtomicReference<Throwable?>()
    private val worker = thread(isDaemon = true) {
        try {
            server.accept().use { script(ServerConn(it)) }
        } catch (t: Throwable) {
            failure.set(t)
        }
    }

    /** Espera a que termine el guion y relanza sus fallos. */
    fun finish() {
        worker.join(5_000)
        failure.get()?.let { throw AssertionError("Fallo en el servidor falso", it) }
    }

    override fun close() {
        server.close()
    }
}
