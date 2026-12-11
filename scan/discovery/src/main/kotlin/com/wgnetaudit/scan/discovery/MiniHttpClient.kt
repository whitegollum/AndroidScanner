// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI

/**
 * Cliente HTTP/1.0 mínimo sobre socket propio para leer documentos de dispositivos de la LAN
 * (p. ej. el XML de descripción UPnP). No sigue redirecciones, limita el tamaño y el tiempo,
 * y solo admite `http://` (NFR-07).
 */
object MiniHttpClient {
    private const val MAX_BYTES = 64 * 1024

    /** Devuelve el cuerpo si la respuesta es 200; nulo ante cualquier error. Llamar desde un hilo de I/O. */
    fun get(url: String, timeoutMs: Int): String? {
        val uri = try {
            URI(url)
        } catch (_: Exception) {
            return null
        }
        if (!uri.scheme.equals("http", ignoreCase = true) || uri.host == null) return null
        val port = if (uri.port in 1..65535) uri.port else 80
        val path = (uri.rawPath?.ifEmpty { "/" } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")

        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(uri.host, port), timeoutMs)
                socket.soTimeout = timeoutMs
                val request = "GET $path HTTP/1.0\r\nHost: ${uri.host}:$port\r\nUser-Agent: WGnetAudit\r\n" +
                    "Accept: text/xml, */*\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().write(request.toByteArray(Charsets.US_ASCII))
                parse(readLimited(socket))
            }
        } catch (_: IOException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun readLimited(socket: Socket): ByteArray {
        val input = socket.getInputStream()
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (out.size() < MAX_BYTES) {
            val n = input.read(buf, 0, minOf(buf.size, MAX_BYTES - out.size()))
            if (n < 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    internal fun parse(raw: ByteArray): String? {
        val text = String(raw, Charsets.ISO_8859_1)
        val split = text.indexOf("\r\n\r\n").takeIf { it >= 0 } ?: return null
        val headerLines = text.substring(0, split).split("\r\n")
        val status = headerLines.firstOrNull() ?: return null
        if (!status.startsWith("HTTP/1.") || status.split(' ').getOrNull(1) != "200") return null
        val chunked = headerLines.any { it.lowercase().replace(" ", "") == "transfer-encoding:chunked" }
        val bodyBytes = raw.copyOfRange(split + 4, raw.size)
        val body = if (chunked) dechunk(bodyBytes) ?: return null else bodyBytes
        return body.toString(Charsets.UTF_8)
    }

    private fun dechunk(data: ByteArray): ByteArray? {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < data.size) {
            val lineEnd = (pos until data.size - 1).firstOrNull { data[it] == '\r'.code.toByte() && data[it + 1] == '\n'.code.toByte() }
                ?: return out.toByteArray()
            val size = String(data, pos, lineEnd - pos, Charsets.US_ASCII).substringBefore(';').trim().toIntOrNull(16) ?: return null
            if (size == 0) break
            val start = lineEnd + 2
            if (start + size > data.size) {
                out.write(data, start, data.size - start)
                break
            }
            out.write(data, start, size)
            pos = start + size + 2
        }
        return out.toByteArray()
    }
}
