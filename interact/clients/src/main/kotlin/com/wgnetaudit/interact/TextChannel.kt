// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.common.net.AddressRanges
import com.wgnetaudit.core.common.net.Ipv4Address
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/** El servidor respondió algo que no cumple el protocolo o supera los límites (FR-INT-06). */
class ProtocolException(message: String) : IOException(message)

/** Abre conexiones TCP; se sustituye en los tests. */
fun interface SocketFactory {
    fun connect(host: Ipv4Address, port: Int, timeoutMs: Int): Socket
}

object DefaultSocketFactory : SocketFactory {
    override fun connect(host: Ipv4Address, port: Int, timeoutMs: Int): Socket = Socket().apply {
        try {
            connect(InetSocketAddress(InetAddress.getByAddress(host.toBytes()), port), timeoutMs)
            soTimeout = timeoutMs
        } catch (e: IOException) {
            close()
            throw e
        }
    }
}

internal object Targets {
    /** Los clientes solo hablan con direcciones de la red local (ETH-01, FR-INT-06). */
    fun requireAuditable(host: Ipv4Address) {
        require(AddressRanges.isAuditable(host)) { "Solo se permiten direcciones de la red local: $host" }
    }

    /** Impide inyectar comandos con saltos de línea en lo que escribe el usuario. */
    fun requireSingleLine(value: String, what: String) {
        require(value.none { it == '\r' || it == '\n' || it == '\u0000' }) { "$what no puede contener saltos de línea" }
    }
}

/** Lectura por líneas con límites, para protocolos de texto (FTP, RTSP). */
internal class LineReader(input: InputStream, private val maxLine: Int = MAX_LINE) {
    private val input = BufferedInputStream(input)

    /** Lee una línea sin el fin de línea; nula si la conexión se cerró antes de empezarla. */
    fun readLine(): String? {
        val buf = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) return if (buf.size() == 0) null else buf.toString(Charsets.UTF_8.name())
            if (b == '\n'.code) break
            if (buf.size() >= maxLine) throw ProtocolException("Línea demasiado larga")
            buf.write(b)
        }
        return buf.toString(Charsets.UTF_8.name()).removeSuffix("\r")
    }

    fun readExactly(count: Int): ByteArray {
        val out = ByteArray(count)
        var read = 0
        while (read < count) {
            val n = input.read(out, read, count - read)
            if (n < 0) throw ProtocolException("Contenido truncado")
            read += n
        }
        return out
    }

    /** Lee hasta que se cierra la conexión, sin pasar de [max] bytes. */
    fun readToEnd(max: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(BUFFER)
        while (true) {
            val n = input.read(buf)
            if (n < 0) return out.toByteArray()
            if (out.size() + n > max) throw ProtocolException("Respuesta demasiado grande")
            out.write(buf, 0, n)
        }
    }

    companion object {
        private const val BUFFER = 8192
        const val MAX_LINE = 8192
    }
}

internal fun OutputStream.writeLine(line: String) {
    write((line + "\r\n").toByteArray(Charsets.UTF_8))
    flush()
}
