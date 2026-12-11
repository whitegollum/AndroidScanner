// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import com.wgnetaudit.core.common.net.Ipv4Address
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/** Lo que se recibió en una conexión: lo que el servidor envió al conectar y la respuesta al payload. */
class Exchange(val banner: ByteArray, val response: ByteArray, val peerCertificates: List<X509Certificate> = emptyList()) {
    val bannerText: String get() = String(banner, Charsets.ISO_8859_1)
    val responseText: String get() = String(response, Charsets.ISO_8859_1)
}

/** Abre una conexión, lee el banner si se pide, envía un payload y lee la respuesta. */
fun interface ServiceConnector {
    /** Devuelve nulo si no se pudo conectar. Llamar desde un hilo de I/O. */
    fun exchange(host: Ipv4Address, port: Int, tls: Boolean, bannerWaitMs: Int, payload: ByteArray?): Exchange?
}

/** Implementación con sockets reales. Límites de tamaño y tiempo en todas las lecturas (NFR-07). */
class SocketServiceConnector(
    private val connectTimeoutMs: Int,
    private val readTimeoutMs: Int,
) : ServiceConnector {

    override fun exchange(host: Ipv4Address, port: Int, tls: Boolean, bannerWaitMs: Int, payload: ByteArray?): Exchange? {
        val plain = Socket()
        return try {
            plain.connect(InetSocketAddress(InetAddress.getByAddress(host.toBytes()), port), connectTimeoutMs)
            val socket = if (tls) InsecureTls.wrap(plain, host.toString(), port, readTimeoutMs) else plain
            val certs = (socket as? SSLSocket)?.session?.peerCertificates?.filterIsInstance<X509Certificate>().orEmpty()
            val input = socket.getInputStream()
            val banner = if (bannerWaitMs > 0) readUpTo(socket, input, bannerWaitMs) else ByteArray(0)
            val response = if (payload != null) {
                socket.getOutputStream().apply { write(payload); flush() }
                readUpTo(socket, input, readTimeoutMs)
            } else {
                ByteArray(0)
            }
            Exchange(banner, response, certs)
        } catch (_: IOException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } finally {
            try {
                plain.close()
            } catch (_: IOException) {
                // nada
            }
        }
    }

    /** Lee hasta EOF, [MAX_BYTES] o silencio: espera [firstWaitMs] al primer byte y poco después. */
    private fun readUpTo(socket: Socket, input: InputStream, firstWaitMs: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        socket.soTimeout = firstWaitMs
        val deadline = System.nanoTime() + (firstWaitMs + TOTAL_EXTRA_MS) * 1_000_000L
        while (out.size() < MAX_BYTES && System.nanoTime() < deadline) {
            val n = try {
                input.read(buf, 0, minOf(buf.size, MAX_BYTES - out.size()))
            } catch (_: SocketTimeoutException) {
                break
            } catch (_: IOException) {
                break
            }
            if (n < 0) break
            out.write(buf, 0, n)
            socket.soTimeout = TRAILING_WAIT_MS
        }
        return out.toByteArray()
    }

    private companion object {
        const val MAX_BYTES = 16 * 1024
        const val TRAILING_WAIT_MS = 400
        const val TOTAL_EXTRA_MS = 2_000
    }
}

/**
 * TLS sin validar el certificado, solo para leer banners públicos (cabecera `Server`, título) de
 * dispositivos de la LAN, que casi siempre usan certificados autofirmados. Nunca se envían por estas
 * conexiones credenciales ni datos del usuario. El certificado se analiza aparte (FR-FP-02).
 */
internal object InsecureTls {
    @Suppress("CustomX509TrustManager", "TrustAllX509TrustManager")
    private object AcceptAll : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private val context: SSLContext by lazy {
        SSLContext.getInstance("TLS").apply { init(null, arrayOf(AcceptAll), SecureRandom()) }
    }

    fun wrap(socket: Socket, host: String, port: Int, timeoutMs: Int): SSLSocket {
        val ssl = context.socketFactory.createSocket(socket, host, port, true) as SSLSocket
        ssl.soTimeout = timeoutMs
        ssl.enabledProtocols = ssl.supportedProtocols.filter { it.startsWith("TLS") }.toTypedArray()
        ssl.startHandshake()
        return ssl
    }
}
