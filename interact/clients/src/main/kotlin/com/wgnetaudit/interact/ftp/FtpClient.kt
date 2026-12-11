// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.ftp

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.LineReader
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import com.wgnetaudit.interact.writeLine
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.OutputStream
import java.net.Socket

/** Respuesta del canal de control: código y líneas de texto (sin el código). */
data class FtpReply(val code: Int, val lines: List<String>) {
    val text: String get() = lines.joinToString("\n")
    val isPositive: Boolean get() = code in 100..399
}

/** El servidor respondió con un código de error a una orden. */
class FtpCommandException(val reply: FtpReply) : IOException("${reply.code} ${reply.text}")

/**
 * Cliente FTP de solo lectura (SPEC-001 FR-INT-03): inicio de sesión, navegar, listar y descargar.
 * No implementa subida, borrado ni renombrado. Siempre en modo pasivo y siempre contra la IP del servidor:
 * la dirección que anuncia `PASV` se ignora (evita que un servidor redirija la conexión de datos).
 *
 * No es seguro entre hilos: una operación a la vez. Las operaciones son bloqueantes; [close] desde otro
 * hilo aborta la operación en curso.
 */
class FtpClient(
    private val host: Ipv4Address,
    private val port: Int = 21,
    private val timeoutMs: Int = 10_000,
    private val sockets: SocketFactory = DefaultSocketFactory,
) : Closeable {
    private var control: Socket? = null
    private var reader: LineReader? = null

    @Volatile
    private var data: Socket? = null

    var banner: String = ""
        private set
    var system: String? = null
        private set
    var features: Set<String> = emptySet()
        private set

    /** Ruta actual según el servidor (`PWD`). */
    var currentPath: String = "/"
        private set

    init {
        Targets.requireAuditable(host)
    }

    fun connect(): FtpReply {
        val socket = sockets.connect(host, port, timeoutMs)
        control = socket
        reader = LineReader(socket.getInputStream())
        val greeting = readReply()
        if (greeting.code != READY) throw FtpCommandException(greeting)
        banner = greeting.text
        return greeting
    }

    /** Inicia sesión y prepara la conexión: tipo binario, UTF-8 si se anuncia y ruta inicial. */
    fun login(user: String, password: String): FtpReply {
        Targets.requireSingleLine(user, "El usuario")
        Targets.requireSingleLine(password, "La contraseña")
        var reply = command("USER $user")
        if (reply.code == NEED_PASSWORD) reply = command("PASS $password")
        if (reply.code != LOGGED_IN && reply.code != COMMAND_OK) throw FtpCommandException(reply)
        features = runCatching { command("FEAT") }.getOrNull()
            ?.takeIf { it.code == FEATURES }
            ?.lines?.drop(1)?.map { it.trim().uppercase() }?.filter { it.isNotEmpty() && !it.startsWith("END") }
            ?.toSet().orEmpty()
        if (features.any { it.startsWith("UTF8") }) runCatching { command("OPTS UTF8 ON") }
        system = command("SYST").takeIf { it.code == SYSTEM }?.text
        expect(command("TYPE I"), COMMAND_OK)
        pwd()
        return reply
    }

    fun pwd(): String {
        val reply = command("PWD")
        if (reply.code != PATH_CREATED) throw FtpCommandException(reply)
        currentPath = parsePwd(reply.text) ?: currentPath
        return currentPath
    }

    fun changeDirectory(path: String): String {
        Targets.requireSingleLine(path, "La ruta")
        val reply = if (path == "..") command("CDUP") else command("CWD $path")
        if (reply.code !in 200..299) throw FtpCommandException(reply)
        return pwd()
    }

    /** Lista la carpeta actual: `MLSD` si el servidor lo anuncia (formato estructurado), si no `LIST`. */
    fun list(): List<FtpEntry> {
        val mlsd = features.any { it.startsWith("MLSD") || it.startsWith("MLST") }
        val bytes = ByteArrayOutputStream()
        transfer(if (mlsd) "MLSD" else "LIST", bytes, MAX_LISTING)
        val lines = bytes.toString(Charsets.UTF_8.name()).lineSequence().map { it.trimEnd('\r') }.filter { it.isNotBlank() }
        return lines.take(MAX_ENTRIES)
            .mapNotNull { if (mlsd) FtpListing.parseMlsd(it) else FtpListing.parseList(it) }
            .filter { it.name != "." && it.name != ".." }
            .sortedWith(compareBy<FtpEntry> { it.type != FtpEntry.Type.DIRECTORY }.thenBy { it.name.lowercase() })
            .toList()
    }

    /**
     * Descarga [name] (relativo a la carpeta actual) en [out]. Si se supera [maxBytes] la transferencia
     * se corta, la conexión se cierra (queda inservible) y se lanza [ProtocolException].
     */
    fun retrieve(name: String, out: OutputStream, maxBytes: Long = Long.MAX_VALUE, onProgress: (Long) -> Unit = {}): Long {
        Targets.requireSingleLine(name, "El nombre")
        return transfer("RETR $name", out, maxBytes, onProgress)
    }

    fun quit() {
        runCatching { command("QUIT") }
        close()
    }

    override fun close() {
        runCatching { data?.close() }
        runCatching { control?.close() }
        control = null
    }

    private fun transfer(cmd: String, out: OutputStream, maxBytes: Long, onProgress: (Long) -> Unit = {}): Long {
        val dataPort = openPassive()
        val socket = sockets.connect(host, dataPort, timeoutMs)
        data = socket
        try {
            val start = command(cmd)
            if (start.code != DATA_ALREADY_OPEN && start.code != OPENING_DATA) throw FtpCommandException(start)
            var total = 0L
            val buf = ByteArray(BUFFER)
            socket.getInputStream().use { input ->
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (total + n > maxBytes) {
                        close()
                        throw ProtocolException("Se ha superado el tamaño máximo ($maxBytes bytes)")
                    }
                    out.write(buf, 0, n)
                    total += n
                    onProgress(total)
                }
            }
            val done = readReply()
            if (done.code !in 200..299) throw FtpCommandException(done)
            return total
        } finally {
            runCatching { socket.close() }
            data = null
        }
    }

    private fun openPassive(): Int {
        val epsv = command("EPSV")
        if (epsv.code == EXTENDED_PASSIVE) {
            parseEpsv(epsv.text)?.let { return it }
        }
        val pasv = command("PASV")
        if (pasv.code != PASSIVE) throw FtpCommandException(pasv)
        return parsePasv(pasv.text) ?: throw ProtocolException("Respuesta PASV no válida")
    }

    private fun command(line: String): FtpReply {
        val socket = control ?: throw IOException("No conectado")
        socket.getOutputStream().writeLine(line)
        return readReply()
    }

    private fun expect(reply: FtpReply, code: Int) {
        if (reply.code != code) throw FtpCommandException(reply)
    }

    private fun readReply(): FtpReply {
        val r = reader ?: throw IOException("No conectado")
        val first = r.readLine() ?: throw ProtocolException("El servidor cerró la conexión")
        val code = parseCode(first) ?: throw ProtocolException("Respuesta no válida: ${first.take(80)}")
        val lines = mutableListOf(first.drop(CODE_PREFIX))
        if (first.length > 3 && first[3] == '-') {
            while (true) {
                if (lines.size > MAX_REPLY_LINES) throw ProtocolException("Respuesta demasiado larga")
                val line = r.readLine() ?: throw ProtocolException("El servidor cerró la conexión")
                if (line.length >= CODE_PREFIX && line.startsWith("$code ")) {
                    lines += line.drop(CODE_PREFIX)
                    break
                }
                lines += line
            }
        }
        return FtpReply(code, lines)
    }

    internal companion object {
        const val READY = 220
        const val NEED_PASSWORD = 331
        const val LOGGED_IN = 230
        const val COMMAND_OK = 200
        const val FEATURES = 211
        const val SYSTEM = 215
        const val PATH_CREATED = 257
        const val PASSIVE = 227
        const val EXTENDED_PASSIVE = 229
        const val DATA_ALREADY_OPEN = 125
        const val OPENING_DATA = 150
        private const val CODE_PREFIX = 4
        private const val MAX_REPLY_LINES = 200
        private const val MAX_LISTING = 2L * 1024 * 1024
        private const val MAX_ENTRIES = 5000
        private const val BUFFER = 16 * 1024
        private const val MAX_PORT = 65535

        fun parseCode(line: String): Int? {
            if (line.length < 3 || !line.take(3).all { it.isDigit() }) return null
            if (line.length > 3 && line[3] != ' ' && line[3] != '-') return null
            return line.take(3).toInt()
        }

        /** `257 "/ruta con ""comillas"""` → `/ruta con "comillas"`. */
        fun parsePwd(text: String): String? {
            val start = text.indexOf('"')
            if (start < 0) return null
            val sb = StringBuilder()
            var i = start + 1
            while (i < text.length) {
                val c = text[i]
                if (c == '"') {
                    if (i + 1 < text.length && text[i + 1] == '"') {
                        sb.append('"')
                        i += 2
                        continue
                    }
                    return sb.toString()
                }
                sb.append(c)
                i++
            }
            return null
        }

        /** `229 Entering Extended Passive Mode (|||6446|)` → 6446. */
        fun parseEpsv(text: String): Int? {
            val m = Regex("""\((.)\1\1(\d{1,5})\1\)""").find(text) ?: return null
            return m.groupValues[2].toIntOrNull()?.takeIf { it in 1..MAX_PORT }
        }

        /** `227 Entering Passive Mode (192,168,1,1,19,137)` → 19*256+137. La IP se ignora. */
        fun parsePasv(text: String): Int? {
            val m = Regex("""(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})""").find(text) ?: return null
            val hi = m.groupValues[5].toInt()
            val lo = m.groupValues[6].toInt()
            if (hi > 255 || lo > 255) return null
            return (hi * 256 + lo).takeIf { it in 1..MAX_PORT }
        }
    }
}
