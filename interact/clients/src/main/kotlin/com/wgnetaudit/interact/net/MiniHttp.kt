// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.net

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.LineReader
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URISyntaxException

/** URL HTTP que apunta siempre al host auditado (FR-INT-06.6). */
data class HttpUrl(val host: Ipv4Address, val port: Int, val path: String) {
    override fun toString() = "http://$host" + (if (port == DEFAULT_PORT) "" else ":$port") + path

    /** Resuelve una URL relativa o absoluta anunciada por el dispositivo; nula si apunta a otro host. */
    fun resolve(reference: String): HttpUrl? = try {
        parse(URI(toString()).resolve(URI(reference.trim())).toString(), host)
    } catch (_: URISyntaxException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    }

    /** La misma URL pero en el host auditado, conservando puerto y ruta (para cámaras detrás de NAT). */
    fun onHost(target: Ipv4Address) = copy(host = target)

    companion object {
        const val DEFAULT_PORT = 80

        /** Analiza una URL `http://`; nula si no es válida o si su host no es [expectedHost] (si se indica). */
        fun parse(url: String, expectedHost: Ipv4Address?): HttpUrl? = parseAnyHost(url)?.takeIf { expectedHost == null || it.host == expectedHost }

        /** Como [parse], pero acepta cualquier IPv4 literal; para reescribirla después con [onHost]. */
        fun parseAnyHost(url: String): HttpUrl? = try {
            val uri = URI(url.trim())
            val host = Ipv4Address.parseOrNull(uri.host.orEmpty())
            if (!uri.scheme.equals("http", ignoreCase = true) || host == null) {
                null
            } else {
                val port = if (uri.port in 1..MAX_PORT) uri.port else DEFAULT_PORT
                val path = (uri.rawPath?.ifEmpty { null } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")
                if (path.any { it.isWhitespace() || it.code < ' '.code }) null else HttpUrl(host, port, path)
            }
        } catch (_: URISyntaxException) {
            null
        }

        private const val MAX_PORT = 65_535
    }
}

data class HttpResponse(val status: Int, val reason: String, val headers: Map<String, List<String>>, val body: ByteArray) {
    fun header(name: String): String? = headers[name.lowercase()]?.firstOrNull()

    val text: String get() = body.toString(Charsets.UTF_8)

    override fun equals(other: Any?) = other is HttpResponse && status == other.status && reason == other.reason &&
        headers == other.headers && body.contentEquals(other.body)

    override fun hashCode() = status * 31 + body.contentHashCode()
}

/**
 * Cliente HTTP/1.1 mínimo para SOAP (UPnP, ONVIF): una conexión por petición, sin redirecciones,
 * con límites de cabeceras y de cuerpo (FR-INT-06.4).
 */
class MiniHttpClient(
    private val target: Ipv4Address,
    private val timeoutMs: Int = 6000,
    private val sockets: SocketFactory = DefaultSocketFactory,
    private val maxBody: Int = MAX_BODY,
) {
    init {
        Targets.requireAuditable(target)
    }

    fun get(url: HttpUrl, headers: Map<String, String> = emptyMap()) = request("GET", url, headers, null)

    fun post(url: HttpUrl, body: ByteArray, headers: Map<String, String>) = request("POST", url, headers, body)

    fun request(method: String, url: HttpUrl, headers: Map<String, String>, body: ByteArray?): HttpResponse {
        require(url.host == target) { "La URL apunta a otro equipo: ${url.host}" }
        headers.forEach { (k, v) ->
            Targets.requireSingleLine(k, "La cabecera")
            Targets.requireSingleLine(v, "La cabecera")
        }
        sockets.connect(url.host, url.port, timeoutMs).use { socket ->
            val head = buildString {
                append("$method ${url.path} HTTP/1.1\r\n")
                append("Host: ${url.host}" + (if (url.port == HttpUrl.DEFAULT_PORT) "" else ":${url.port}") + "\r\n")
                append("User-Agent: WGnetAudit\r\n")
                append("Connection: close\r\n")
                headers.forEach { (k, v) -> append("$k: $v\r\n") }
                if (body != null) append("Content-Length: ${body.size}\r\n")
                append("\r\n")
            }
            val out = socket.getOutputStream()
            out.write(head.toByteArray(Charsets.UTF_8))
            body?.let { out.write(it) }
            out.flush()
            return readResponse(LineReader(socket.getInputStream()), maxBody)
        }
    }

    companion object {
        const val MAX_BODY = 1_048_576
        private const val MAX_HEADERS = 100
        private val STATUS = Regex("""HTTP/\d\.\d (\d{3})(?: (.*))?""")

        internal fun readResponse(reader: LineReader, maxBody: Int = MAX_BODY): HttpResponse {
            var line = reader.readLine() ?: throw ProtocolException("Respuesta HTTP vacía")
            var match = STATUS.matchEntire(line) ?: throw ProtocolException("Respuesta no HTTP: ${line.take(60)}")
            var headers = readHeaders(reader)
            // 100 Continue: le sigue la respuesta real.
            while (match.groupValues[1] == "100") {
                line = reader.readLine() ?: throw ProtocolException("Respuesta HTTP truncada")
                match = STATUS.matchEntire(line) ?: throw ProtocolException("Respuesta no HTTP: ${line.take(60)}")
                headers = readHeaders(reader)
            }
            val status = match.groupValues[1].toInt()
            val body = when {
                headers["transfer-encoding"]?.any { it.contains("chunked", ignoreCase = true) } == true -> readChunked(reader, maxBody)
                headers["content-length"] != null -> {
                    val length = headers.getValue("content-length").first().trim().toLongOrNull()
                        ?: throw ProtocolException("Content-Length no válido")
                    if (length < 0 || length > maxBody) throw ProtocolException("Respuesta demasiado grande")
                    reader.readExactly(length.toInt())
                }
                else -> reader.readToEnd(maxBody)
            }
            return HttpResponse(status, match.groupValues[2], headers, body)
        }

        private fun readHeaders(reader: LineReader): Map<String, List<String>> {
            val headers = LinkedHashMap<String, MutableList<String>>()
            var count = 0
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
                if (++count > MAX_HEADERS) throw ProtocolException("Demasiadas cabeceras")
                val colon = line.indexOf(':')
                if (colon <= 0) continue
                headers.getOrPut(line.substring(0, colon).trim().lowercase()) { mutableListOf() } += line.substring(colon + 1).trim()
            }
            return headers
        }

        private fun readChunked(reader: LineReader, maxBody: Int): ByteArray {
            val out = ByteArrayOutputStream()
            while (true) {
                val sizeLine = reader.readLine() ?: throw ProtocolException("Fragmento truncado")
                val size = sizeLine.substringBefore(';').trim().toIntOrNull(HEX) ?: throw ProtocolException("Fragmento no válido")
                if (size < 0 || out.size().toLong() + size > maxBody) throw ProtocolException("Respuesta demasiado grande")
                if (size == 0) break
                out.write(reader.readExactly(size))
                reader.readLine()
            }
            return out.toByteArray()
        }

        private const val HEX = 16
    }
}
