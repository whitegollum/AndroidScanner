// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.rtsp

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.LineReader
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import java.io.Closeable
import java.io.IOException
import java.net.Socket
import java.net.URLEncoder

/** Usuario y contraseña escritos por el usuario (FR-INT-06: solo en memoria). */
data class Credentials(val user: String, val password: String) {
    override fun toString(): String = "Credentials(user=$user, password=***)"
}

data class RtspResponse(
    val status: Int,
    val reason: String,
    /** Cabeceras con el nombre en minúsculas. */
    val headers: Map<String, List<String>>,
    val body: String,
) {
    fun header(name: String): String? = headers[name.lowercase()]?.firstOrNull()
}

/** Resultado de probar una ruta: código de estado y, si respondió 200 a DESCRIBE, el SDP. */
data class RtspPathResult(val path: String, val status: Int, val sdp: SdpSession? = null)

/**
 * Cliente RTSP mínimo (SPEC-001 FR-INT-04): `OPTIONS` y `DESCRIBE` con autenticación Basic o Digest.
 * La reproducción del vídeo la hace Media3 en la app; aquí solo se consulta qué ofrece la cámara.
 */
class RtspClient(
    private val host: Ipv4Address,
    private val port: Int = DEFAULT_PORT,
    private val timeoutMs: Int = 6_000,
    private val sockets: SocketFactory = DefaultSocketFactory,
    private val cnonce: () -> String = { java.util.UUID.randomUUID().toString().replace("-", "").take(16) },
) : Closeable {
    private var socket: Socket? = null
    private var reader: LineReader? = null
    private var cseq = 0

    init {
        Targets.requireAuditable(host)
    }

    fun url(path: String): String = "rtsp://$host:$port${normalize(path)}"

    fun options(path: String = "/"): RtspResponse = request("OPTIONS", url(path), null)

    /** `DESCRIBE` con reintento autenticado si el servidor responde 401 y hay credenciales. */
    fun describe(path: String, credentials: Credentials?): RtspResponse {
        val uri = url(path)
        val first = request("DESCRIBE", uri, null, accept = true)
        if (first.status != UNAUTHORIZED || credentials == null) return first
        val auth = Authorization.build(first.headers["www-authenticate"].orEmpty(), "DESCRIBE", uri, credentials, cnonce())
            ?: return first
        return request("DESCRIBE", uri, auth, accept = true)
    }

    /** Prueba rutas habituales de cámaras (no credenciales, §1.4) y devuelve las que no dan 404. */
    fun probe(paths: List<String> = COMMON_PATHS, credentials: Credentials?, onProgress: (Int) -> Unit = {}): List<RtspPathResult> =
        paths.mapIndexedNotNull { i, path ->
            onProgress(i)
            val response = runCatching { describe(path, credentials) }.getOrElse {
                close()
                return@mapIndexedNotNull null
            }
            val sdp = if (response.status == OK) Sdp.parse(response.body) else null
            RtspPathResult(path, response.status, sdp).takeIf { response.status != NOT_FOUND && response.status != BAD_REQUEST }
        }

    override fun close() {
        runCatching { socket?.close() }
        socket = null
    }

    private fun request(method: String, uri: String, authorization: String?, accept: Boolean = false): RtspResponse {
        val s = socket ?: sockets.connect(host, port, timeoutMs).also {
            socket = it
            reader = LineReader(it.getInputStream())
        }
        val sb = StringBuilder()
        sb.append("$method $uri RTSP/1.0\r\n")
        sb.append("CSeq: ${++cseq}\r\n")
        sb.append("User-Agent: WGnetAudit\r\n")
        if (accept) sb.append("Accept: application/sdp\r\n")
        authorization?.let { sb.append("Authorization: $it\r\n") }
        sb.append("\r\n")
        try {
            s.getOutputStream().apply { write(sb.toString().toByteArray(Charsets.UTF_8)); flush() }
            val response = readResponse()
            if (response.header("connection")?.equals("close", ignoreCase = true) == true) close()
            return response
        } catch (e: IOException) {
            close()
            throw e
        }
    }

    private fun readResponse(): RtspResponse {
        val r = reader ?: throw IOException("No conectado")
        val status = r.readLine() ?: throw ProtocolException("El servidor cerró la conexión")
        val m = STATUS.find(status) ?: throw ProtocolException("Respuesta no RTSP: ${status.take(80)}")
        val headers = LinkedHashMap<String, MutableList<String>>()
        var count = 0
        while (true) {
            val line = r.readLine() ?: throw ProtocolException("Cabeceras truncadas")
            if (line.isEmpty()) break
            if (++count > MAX_HEADERS) throw ProtocolException("Demasiadas cabeceras")
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            headers.getOrPut(line.substring(0, colon).trim().lowercase()) { mutableListOf() } += line.substring(colon + 1).trim()
        }
        val length = headers["content-length"]?.firstOrNull()?.toIntOrNull() ?: 0
        if (length < 0 || length > MAX_BODY) throw ProtocolException("Cuerpo demasiado grande")
        val body = if (length > 0) r.readExactly(length).toString(Charsets.UTF_8) else ""
        return RtspResponse(m.groupValues[1].toInt(), m.groupValues[2], headers, body)
    }

    companion object {
        const val DEFAULT_PORT = 554
        const val OK = 200
        const val BAD_REQUEST = 400
        const val UNAUTHORIZED = 401
        const val NOT_FOUND = 404
        private const val MAX_HEADERS = 100
        private const val MAX_BODY = 64 * 1024
        private val STATUS = Regex("""^RTSP/\d\.\d\s+(\d{3})\s*(.*)$""")

        /** Rutas de flujo habituales en cámaras domésticas (genéricas y de fabricantes comunes). */
        val COMMON_PATHS = listOf(
            "/", "/live", "/live.sdp", "/stream1", "/stream", "/h264", "/11", "/1", "/0",
            "/onvif1", "/live/ch00_0", "/ch0_0.h264", "/av0_0", "/videoMain", "/media/video1", "/unicast",
            "/cam/realmonitor?channel=1&subtype=0", "/Streaming/Channels/101", "/axis-media/media.amp",
            "/MediaInput/h264", "/live/main", "/h264Preview_01_main",
        )

        fun normalize(path: String): String {
            Targets.requireSingleLine(path, "La ruta")
            val p = path.trim()
            require(' ' !in p) { "La ruta no puede contener espacios" }
            return if (p.startsWith("/")) p else "/$p"
        }

        /** URL para el reproductor, con las credenciales codificadas en la parte de usuario. */
        fun playbackUrl(host: Ipv4Address, port: Int, path: String, credentials: Credentials?): String {
            val userInfo = credentials?.takeIf { it.user.isNotEmpty() }?.let {
                enc(it.user) + ":" + enc(it.password) + "@"
            }.orEmpty()
            return "rtsp://$userInfo$host:$port${normalize(path)}"
        }

        private fun enc(s: String) = URLEncoder.encode(s, Charsets.UTF_8.name()).replace("+", "%20")
    }
}
