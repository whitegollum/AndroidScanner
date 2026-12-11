// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.shell

import com.jcraft.jsch.ChannelShell
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.JSchException
import com.jcraft.jsch.Session
import com.jcraft.jsch.UIKeyboardInteractive
import com.jcraft.jsch.UserInfo
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64

/** Clave pública del servidor SSH, para que el usuario la acepte antes de autenticar (FR-INT-17). */
data class SshHostKey(val type: String, val fingerprint: String) {
    companion object {
        /** Huella al estilo de OpenSSH: `SHA256:` + Base64 sin relleno del SHA-256 de la clave. */
        fun of(blob: ByteArray): SshHostKey {
            val digest = MessageDigest.getInstance("SHA-256").digest(blob)
            return SshHostKey(typeOf(blob), "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest))
        }

        /** El blob empieza por el nombre del algoritmo como cadena SSH (longitud de 4 bytes + texto). */
        internal fun typeOf(blob: ByteArray): String {
            if (blob.size < LENGTH_BYTES) return "?"
            val len = (0 until LENGTH_BYTES).fold(0) { acc, i -> (acc shl BYTE_BITS) or (blob[i].toInt() and BYTE_MASK) }
            if (len <= 0 || len > blob.size - LENGTH_BYTES || len > MAX_TYPE) return "?"
            return String(blob, LENGTH_BYTES, len, Charsets.US_ASCII)
        }

        private const val LENGTH_BYTES = 4
        private const val BYTE_BITS = 8
        private const val BYTE_MASK = 0xFF
        private const val MAX_TYPE = 64
    }
}

/** El usuario no aceptó la clave del servidor. */
class SshHostKeyRejectedException : IOException("Clave del servidor rechazada")

/** Usuario o contraseña incorrectos (no se reintenta, §1.4). */
class SshAuthException : IOException("Autenticación fallida")

/** Sesión SSH con un canal `shell` y un PTY `dumb` (FR-INT-17). */
class SshSession internal constructor(private val session: Session, private val channel: ChannelShell, input: InputStream) : ShellSession {
    private val reader = InputStreamReader(input, Charsets.UTF_8)
    private val output: OutputStream = channel.outputStream
    private val ansi = AnsiStripper()
    private val writeLock = Any()

    /** El PTY remoto ya repite lo que se escribe. */
    override val localEcho: Boolean = false

    override fun read(): String? {
        val buf = CharArray(BUFFER)
        while (true) {
            val n = try {
                reader.read(buf)
            } catch (_: IOException) {
                -1
            }
            if (n < 0) return null
            val text = ansi.feed(String(buf, 0, n))
            if (text.isNotEmpty()) return text
        }
    }

    override fun send(line: String) {
        Targets.requireSingleLine(line, "La línea")
        write((line + "\n").toByteArray(Charsets.UTF_8))
    }

    override fun sendControl(code: Int) {
        require(code in 0..31) { "Tecla de control no válida: $code" }
        write(byteArrayOf(code.toByte()))
    }

    private fun write(bytes: ByteArray) = synchronized(writeLock) {
        output.write(bytes)
        output.flush()
    }

    override fun close() {
        channel.disconnect()
        session.disconnect()
    }

    private companion object {
        const val BUFFER = 4_096
    }
}

/**
 * Cliente SSH sobre JSch (D-51). Solo contra la LAN auditada (ETH-01); la contraseña se usa una sola vez
 * (por `password` o por `keyboard-interactive`) y nunca se reintenta (§1.4).
 */
class SshClient(private val sockets: SocketFactory = DefaultSocketFactory, private val timeoutMs: Int = TIMEOUT_MS) {
    /**
     * [approveHostKey] se llama desde el hilo de conexión antes de autenticar y puede bloquear hasta que
     * el usuario decida.
     */
    fun connect(host: Ipv4Address, port: Int, user: String, password: String, approveHostKey: (SshHostKey) -> Boolean): SshSession {
        Targets.requireAuditable(host)
        Targets.requireSingleLine(user, "El usuario")
        require(user.isNotBlank()) { "Falta el usuario" }
        val jsch = JSch()
        val session = jsch.getSession(user, host.toString(), port)
        var rejected = false
        session.setSocketFactory(JschSockets(sockets, host, timeoutMs))
        session.hostKeyRepository = ApprovingRepository { key ->
            approveHostKey(key).also { rejected = !it }
        }
        session.setConfig("StrictHostKeyChecking", "yes")
        session.setConfig("PreferredAuthentications", "password,keyboard-interactive")
        session.userInfo = OneShotPassword(password)
        try {
            session.connect(timeoutMs)
            val channel = session.openChannel("shell") as ChannelShell
            channel.setPtyType(TERMINAL_TYPE, COLUMNS, ROWS, 0, 0)
            val input = channel.inputStream
            channel.connect(timeoutMs)
            return SshSession(session, channel, input)
        } catch (e: JSchException) {
            session.disconnect()
            throw when {
                rejected -> SshHostKeyRejectedException()
                e.message?.startsWith("Auth") == true -> SshAuthException()
                e.cause is IOException -> e.cause as IOException
                else -> IOException(e.message, e)
            }
        }
    }

    /** Acepta la clave solo si el usuario la aprueba; no guarda hosts conocidos. */
    private class ApprovingRepository(private val approve: (SshHostKey) -> Boolean) : HostKeyRepository {
        override fun check(host: String?, key: ByteArray): Int =
            if (approve(SshHostKey.of(key))) HostKeyRepository.OK else HostKeyRepository.NOT_INCLUDED

        override fun add(hostkey: HostKey?, ui: UserInfo?) = Unit
        override fun remove(host: String?, type: String?) = Unit
        override fun remove(host: String?, type: String?, key: ByteArray?) = Unit
        override fun getKnownHostsRepositoryID(): String = "wgnetaudit-memory"
        override fun getHostKey(): Array<HostKey> = emptyArray()
        override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()
    }

    /** Entrega la contraseña una sola vez, sea cual sea el método de autenticación. */
    private class OneShotPassword(private val password: String) : UserInfo, UIKeyboardInteractive {
        private var used = false

        private fun take(): Boolean = (!used).also { used = true }

        override fun getPassphrase(): String? = null
        override fun getPassword(): String = password
        override fun promptPassword(message: String?): Boolean = take()
        override fun promptPassphrase(message: String?): Boolean = false
        override fun promptYesNo(message: String?): Boolean = false
        override fun showMessage(message: String?) = Unit

        override fun promptKeyboardInteractive(
            destination: String?,
            name: String?,
            instruction: String?,
            prompt: Array<out String>,
            echo: BooleanArray,
        ): Array<String>? {
            if (prompt.isEmpty()) return emptyArray()
            if (!take()) return null
            return Array(prompt.size) { i -> if (echo[i]) "" else password }
        }
    }

    /** Usa la fábrica de sockets de la app (destino ya validado) en lugar de resolver nombres. */
    private class JschSockets(private val sockets: SocketFactory, private val host: Ipv4Address, private val timeoutMs: Int) :
        com.jcraft.jsch.SocketFactory {
        override fun createSocket(h: String?, port: Int): Socket = sockets.connect(host, port, timeoutMs)
        override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()
        override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
    }

    companion object {
        const val PORT = 22
        private const val TIMEOUT_MS = 10_000
        private const val TERMINAL_TYPE = "dumb"
        private const val COLUMNS = 80
        private const val ROWS = 24
    }
}
