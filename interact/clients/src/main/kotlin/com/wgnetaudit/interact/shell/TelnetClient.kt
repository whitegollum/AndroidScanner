// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.shell

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.Socket

/**
 * Negociación Telnet mínima (RFC 854/855, FR-INT-17): acepta que el servidor haga eco (ECHO) y suprima
 * el "go ahead" (SGA), anuncia el tipo de terminal `DUMB` y rechaza el resto. Solo responde cuando cambia
 * el estado de una opción, para no entrar en bucles de negociación.
 */
class TelnetNegotiator {
    private enum class State { DATA, IAC, OPTION, SB, SB_IAC }

    /** Resultado de procesar un trozo: datos para el usuario y respuestas para el servidor. */
    class Result(val data: ByteArray, val reply: ByteArray)

    private var state = State.DATA
    private var command = 0
    private val subnegotiation = ByteArrayOutputStream()
    private val remoteOn = mutableSetOf<Int>()
    private val localOn = mutableSetOf<Int>()

    /** El servidor tiene activado ECHO. */
    val serverEcho: Boolean get() = ECHO in remoteOn

    fun feed(bytes: ByteArray, length: Int = bytes.size): Result {
        val data = ByteArrayOutputStream(length)
        val reply = ByteArrayOutputStream()
        for (i in 0 until length) {
            val b = bytes[i].toInt() and BYTE
            state = when (state) {
                State.DATA -> if (b == IAC) State.IAC else { data.write(b); State.DATA }
                State.IAC -> when (b) {
                    IAC -> { data.write(IAC); State.DATA }
                    WILL, WONT, DO, DONT -> { command = b; State.OPTION }
                    SB -> { subnegotiation.reset(); State.SB }
                    else -> State.DATA // NOP, GA, AYT…: se ignoran
                }
                State.OPTION -> { negotiate(command, b, reply); State.DATA }
                State.SB -> if (b == IAC) State.SB_IAC else { if (subnegotiation.size() < MAX_SB) subnegotiation.write(b); State.SB }
                State.SB_IAC -> when (b) {
                    SE -> { subnegotiate(subnegotiation.toByteArray(), reply); State.DATA }
                    IAC -> { subnegotiation.write(IAC); State.SB }
                    else -> State.SB
                }
            }
        }
        return Result(data.toByteArray(), reply.toByteArray())
    }

    private fun negotiate(command: Int, option: Int, reply: ByteArrayOutputStream) {
        when (command) {
            WILL -> if (option in ACCEPT_REMOTE) {
                if (remoteOn.add(option)) reply.write(byteArrayOf(IAC, DO, option))
            } else {
                reply.write(byteArrayOf(IAC, DONT, option))
            }
            WONT -> if (remoteOn.remove(option)) reply.write(byteArrayOf(IAC, DONT, option))
            DO -> if (option in ACCEPT_LOCAL) {
                if (localOn.add(option)) reply.write(byteArrayOf(IAC, WILL, option))
            } else {
                reply.write(byteArrayOf(IAC, WONT, option))
            }
            DONT -> if (localOn.remove(option)) reply.write(byteArrayOf(IAC, WONT, option))
        }
    }

    private fun subnegotiate(body: ByteArray, reply: ByteArrayOutputStream) {
        if (body.size >= 2 && body[0].toInt() and BYTE == TTYPE && body[1].toInt() == TTYPE_SEND && TTYPE in localOn) {
            reply.write(byteArrayOf(IAC, SB, TTYPE, TTYPE_IS))
            reply.write(TERMINAL_TYPE.toByteArray(Charsets.US_ASCII))
            reply.write(byteArrayOf(IAC, SE))
        }
    }

    private fun byteArrayOf(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    companion object {
        const val IAC = 255
        const val DONT = 254
        const val DO = 253
        const val WONT = 252
        const val WILL = 251
        const val SB = 250
        const val SE = 240
        const val ECHO = 1
        const val SGA = 3
        const val TTYPE = 24
        private const val TTYPE_IS = 0
        private const val TTYPE_SEND = 1
        private const val BYTE = 0xFF
        private const val MAX_SB = 256
        const val TERMINAL_TYPE = "DUMB"
        private val ACCEPT_REMOTE = setOf(ECHO, SGA)
        private val ACCEPT_LOCAL = setOf(SGA, TTYPE)
    }
}

/** Sesión Telnet abierta (FR-INT-17). */
class TelnetSession internal constructor(private val socket: Socket) : ShellSession {
    private val input = socket.getInputStream()
    private val output: OutputStream = socket.getOutputStream()
    private val negotiator = TelnetNegotiator()
    private val utf8 = Utf8Chunks()
    private val ansi = AnsiStripper()
    private val writeLock = Any()

    override val localEcho: Boolean get() = !negotiator.serverEcho

    override fun read(): String? {
        val buf = ByteArray(BUFFER)
        while (true) {
            val n = input.read(buf)
            if (n < 0) return null
            val result = negotiator.feed(buf, n)
            if (result.reply.isNotEmpty()) write(result.reply)
            val text = ansi.feed(utf8.decode(result.data))
            if (text.isNotEmpty()) return text
        }
    }

    override fun send(line: String) {
        Targets.requireSingleLine(line, "La línea")
        // Un 0xFF en los datos se duplica para que no se lea como IAC.
        val bytes = line.toByteArray(Charsets.UTF_8).flatMap { b ->
            if (b.toInt() and 0xFF == TelnetNegotiator.IAC) listOf(b, b) else listOf(b)
        }.toByteArray()
        write(bytes + CRLF)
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
    }
}

/** Abre sesiones Telnet solo contra la LAN auditada (ETH-01). */
class TelnetClient(private val sockets: SocketFactory = DefaultSocketFactory, private val timeoutMs: Int = TIMEOUT_MS) {
    fun connect(host: Ipv4Address, port: Int = PORT): TelnetSession {
        Targets.requireAuditable(host)
        val socket = sockets.connect(host, port, timeoutMs)
        // En un terminal interactivo la espera de datos no tiene límite; close() la interrumpe.
        socket.soTimeout = 0
        return TelnetSession(socket)
    }

    companion object {
        const val PORT = 23
        private const val TIMEOUT_MS = 5_000
    }
}
