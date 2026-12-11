// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.vulndb

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.util.ArrayDeque
import java.util.zip.GZIPInputStream

class HttpResponse(val code: Int, val body: String, val retryAfterSeconds: Long? = null)

/** Cliente HTTP mínimo; interfaz para poder sustituirlo en tests. */
fun interface HttpFetcher {
    /** Lanza [IOException] si no hay conexión. */
    suspend fun get(url: String, headers: Map<String, String>): HttpResponse
}

/**
 * HTTPS con `HttpURLConnection` (sin dependencias). Solo se usa contra APIs públicas de
 * vulnerabilidades y nunca se envían datos de la red del usuario (ETH-04).
 */
class UrlConnectionFetcher(
    private val connectTimeoutMs: Int = 15_000,
    private val readTimeoutMs: Int = 60_000,
    private val maxBytes: Int = 40 * 1024 * 1024,
) : HttpFetcher {
    override suspend fun get(url: String, headers: Map<String, String>): HttpResponse = withContext(Dispatchers.IO) {
        require(url.startsWith("https://")) { "Solo HTTPS (NFR-06)" }
        val connection = URI(url).toURL().openConnection() as HttpURLConnection
        try {
            connection.connectTimeout = connectTimeoutMs
            connection.readTimeout = readTimeoutMs
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("User-Agent", "WGnetAudit (open source network auditor)")
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Accept-Encoding", "gzip")
            headers.forEach { (k, v) -> connection.setRequestProperty(k, v) }
            val code = connection.responseCode
            val stream = (if (code in 200..299) connection.inputStream else connection.errorStream) ?: return@withContext HttpResponse(code, "")
            val input = if (connection.contentEncoding.equals("gzip", ignoreCase = true)) GZIPInputStream(stream) else stream
            val out = ByteArrayOutputStream()
            input.use {
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = it.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > maxBytes) throw IOException("Respuesta demasiado grande")
                }
            }
            HttpResponse(code, out.toString(Charsets.UTF_8.name()), connection.getHeaderField("Retry-After")?.toLongOrNull())
        } finally {
            connection.disconnect()
        }
    }
}

/**
 * Límite de peticiones en ventana deslizante (FR-VULN-04): NVD permite 5 peticiones cada 30 s
 * sin clave y 50 con clave.
 */
class WindowRateLimiter(
    private val maxRequests: Int,
    private val windowMillis: Long,
    private val clock: () -> Long = System::currentTimeMillis,
    private val sleep: suspend (Long) -> Unit = { delay(it) },
) {
    private val mutex = Mutex()
    private val sent = ArrayDeque<Long>()

    suspend fun acquire() = mutex.withLock {
        while (true) {
            val now = clock()
            while (sent.isNotEmpty() && now - sent.peekFirst() >= windowMillis) sent.pollFirst()
            if (sent.size < maxRequests) {
                sent.addLast(now)
                return@withLock
            }
            sleep(windowMillis - (now - sent.peekFirst()) + MARGIN_MS)
        }
    }

    private companion object {
        const val MARGIN_MS = 250L
    }
}
