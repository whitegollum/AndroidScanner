// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.shell

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import java.net.Socket

/**
 * Sesión TCP sin protocolo (FR-INT-21): muestra lo que llega como texto y envía cada línea con el fin de
 * línea que diga [crlf] en ese momento. Al conectar no envía nada.
 */
class RawTcpSession internal constructor(private val socket: Socket, private val crlf: () -> Boolean) : ShellSession {
    private val input = socket.getInputStream()
    private val output = socket.getOutputStream()
    private val utf8 = Utf8Chunks()
    private val ansi = AnsiStripper()
    private val writeLock = Any()

    override val localEcho: Boolean = true

    override fun read(): String? {
        val buf = ByteArray(BUFFER)
        while (true) {
            val n = input.read(buf)
            if (n < 0) return null
            val text = ansi.feed(utf8.decode(buf, n))
            if (text.isNotEmpty()) return text
        }
    }

    override fun send(line: String) {
        Targets.requireSingleLine(line, "La línea")
        write(line.toByteArray(Charsets.UTF_8) + if (crlf()) CRLF else LF)
    }

    override fun sendControl(code: Int) {
        require(code in 0..31) { "Tecla de control no válida: $code" }
        write(byteArrayOf(code.toByte()))
    }

    private fun write(bytes: ByteArray) = synchronized(writeLock) {
        output.write(bytes)
        output.flush()
    }

    override fun close() = socket.close()

    private companion object {
        const val BUFFER = 4_096
        val CRLF = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
        val LF = byteArrayOf('\n'.code.toByte())
    }
}

/** Abre sesiones TCP sin protocolo solo contra la LAN auditada (ETH-01). */
class RawTcpClient(private val sockets: SocketFactory = DefaultSocketFactory, private val timeoutMs: Int = TIMEOUT_MS) {
    fun connect(host: Ipv4Address, port: Int, crlf: () -> Boolean = { true }): RawTcpSession {
        Targets.requireAuditable(host)
        require(port in 1..MAX_PORT) { "Puerto no válido: $port" }
        val socket = sockets.connect(host, port, timeoutMs)
        // Terminal interactivo: la espera de datos no tiene límite; close() la interrumpe.
        socket.soTimeout = 0
        return RawTcpSession(socket, crlf)
    }

    private companion object {
        const val TIMEOUT_MS = 5_000
        const val MAX_PORT = 65_535
    }
}
