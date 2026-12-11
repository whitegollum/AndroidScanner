// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.CertificateInfo
import com.wgnetaudit.core.model.discovery.TlsInfo
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * Análisis TLS de un puerto (SPEC-001 FR-FP-02) con ClientHello construidos a mano sobre TCP,
 * para no depender de lo que la pila TLS de Android permita (Conscrypt ya no ofrece TLS 1.0/1.1):
 * - ¿Admite TLS 1.3? (ClientHello con `supported_versions` y `key_share`).
 * - Certificado del servidor (en TLS ≤ 1.2 viaja sin cifrar en el handshake).
 * - ¿Acepta todavía TLS 1.1 o 1.0?
 * Nunca se completa el handshake ni se envían datos de aplicación.
 */
class TlsAnalyzer(
    private val connectTimeoutMs: Int,
    private val readTimeoutMs: Int,
    /** Respaldo para servidores solo TLS 1.3 (certificado cifrado): handshake completo sin validar. */
    private val certificateFallback: (Ipv4Address, Int) -> X509Certificate? = { host, port -> fetchWithJsse(host, port, connectTimeoutMs, readTimeoutMs) },
) {
    fun analyze(host: Ipv4Address, port: Int): TlsInfo? {
        val modern = hello(host, port, TlsHello.clientHello(maxVersion = TlsHello.TLS12, offerTls13 = true))
        val tls12 = hello(host, port, TlsHello.clientHello(maxVersion = TlsHello.TLS12, offerTls13 = false))
        if (modern?.serverVersion == null && tls12?.serverVersion == null) return null

        val supports13 = modern?.selectedVersion == TlsHello.TLS13
        val legacy = buildList {
            if (hello(host, port, TlsHello.clientHello(TlsHello.TLS11, false))?.serverVersion == TlsHello.TLS11) add("TLS 1.1")
            if (hello(host, port, TlsHello.clientHello(TlsHello.TLS10, false))?.serverVersion == TlsHello.TLS10) add("TLS 1.0")
        }
        val certificate = tls12?.certificates?.firstOrNull()?.let(::parseCertificate)
            ?: certificateFallback(host, port)
        val negotiated = if (supports13) "TLS 1.3" else TlsHello.label(tls12?.serverVersion ?: modern?.serverVersion)
        return TlsInfo(
            negotiatedVersion = negotiated,
            supportsTls13 = supports13,
            legacyVersionsAccepted = legacy,
            certificate = certificate?.let(::describe),
        )
    }

    private fun hello(host: Ipv4Address, port: Int, clientHello: ByteArray): TlsHello.ServerResponse? = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(InetAddress.getByAddress(host.toBytes()), port), connectTimeoutMs)
            socket.soTimeout = readTimeoutMs
            socket.getOutputStream().apply { write(clientHello); flush() }
            TlsHello.readServerResponse(socket.getInputStream())
        }
    } catch (_: IOException) {
        null
    }

    companion object {
        private fun parseCertificate(der: ByteArray): X509Certificate? = try {
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as? X509Certificate
        } catch (_: Exception) {
            null
        }

        private fun fetchWithJsse(host: Ipv4Address, port: Int, connectTimeoutMs: Int, readTimeoutMs: Int): X509Certificate? =
            SocketServiceConnector(connectTimeoutMs, readTimeoutMs)
                .exchange(host, port, tls = true, bannerWaitMs = 0, payload = null)
                ?.peerCertificates?.firstOrNull()

        internal fun describe(cert: X509Certificate): CertificateInfo {
            val selfSigned = cert.subjectX500Principal == cert.issuerX500Principal && try {
                cert.verify(cert.publicKey)
                true
            } catch (_: Exception) {
                false
            }
            val key = cert.publicKey
            val bits = when (key) {
                is RSAPublicKey -> key.modulus.bitLength()
                is ECPublicKey -> key.params.order.bitLength()
                else -> null
            }
            val sans = try {
                cert.subjectAlternativeNames?.mapNotNull { it.getOrNull(1)?.toString() }.orEmpty()
            } catch (_: Exception) {
                emptyList()
            }
            return CertificateInfo(
                subject = commonName(cert.subjectX500Principal.name),
                issuer = commonName(cert.issuerX500Principal.name),
                notBeforeMillis = cert.notBefore.time,
                notAfterMillis = cert.notAfter.time,
                selfSigned = selfSigned,
                keyAlgorithm = key.algorithm,
                keyBits = bits,
                signatureAlgorithm = cert.sigAlgName,
                subjectAltNames = sans.take(MAX_SANS),
            )
        }

        /** "CN=router.local,O=ACME" → "router.local"; si no hay CN, el nombre completo. (Android no tiene javax.naming.) */
        internal fun commonName(rfc2253: String): String =
            Regex("""(?:^|,)\s*CN=((?:\\.|[^,])+)""").find(rfc2253)?.groupValues?.get(1)?.replace("\\,", ",")?.trim() ?: rfc2253

        private const val MAX_SANS = 10
    }
}

/** Construcción de ClientHello y lectura de la respuesta del servidor hasta ServerHelloDone. */
internal object TlsHello {
    const val TLS10 = 0x0301
    const val TLS11 = 0x0302
    const val TLS12 = 0x0303
    const val TLS13 = 0x0304

    private const val RECORD_HANDSHAKE = 22
    private const val RECORD_ALERT = 21
    private const val RECORD_CCS = 20
    private const val HS_SERVER_HELLO = 2
    private const val HS_CERTIFICATE = 11
    private const val HS_SERVER_HELLO_DONE = 14
    private const val MAX_BYTES = 64 * 1024

    private val random = SecureRandom()

    fun label(version: Int?): String? = when (version) {
        TLS10 -> "TLS 1.0"
        TLS11 -> "TLS 1.1"
        TLS12 -> "TLS 1.2"
        TLS13 -> "TLS 1.3"
        0x0300 -> "SSL 3.0"
        null -> null
        else -> "0x%04x".format(version)
    }

    data class ServerResponse(
        /** `server_version` del ServerHello (en TLS 1.3 vale 0x0303). */
        val serverVersion: Int?,
        /** Versión de la extensión `supported_versions` (solo TLS 1.3). */
        val selectedVersion: Int?,
        val certificates: List<ByteArray>,
        val alert: Int?,
    )

    fun clientHello(maxVersion: Int, offerTls13: Boolean): ByteArray {
        val ciphers = buildList {
            if (offerTls13) addAll(listOf(0x1301, 0x1302, 0x1303))
            addAll(listOf(0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014))
            addAll(listOf(0x009C, 0x009D, 0x002F, 0x0035, 0x000A))
        }
        val extensions = ByteArrayOutputStream().apply {
            ext(0x000A, u16(6) + u16(0x001D) + u16(0x0017) + u16(0x0018)) // supported_groups
            ext(0x000B, byteArrayOf(1, 0)) // ec_point_formats
            if (maxVersion >= TLS12) {
                val algs = listOf(0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203)
                ext(0x000D, u16(algs.size * 2) + algs.fold(ByteArray(0)) { acc, a -> acc + u16(a) }) // signature_algorithms
            }
            ext(0xFF01, byteArrayOf(0)) // renegotiation_info
            if (offerTls13) {
                ext(0x002B, byteArrayOf(4) + u16(TLS13) + u16(TLS12)) // supported_versions
                ext(0x002D, byteArrayOf(1, 1)) // psk_key_exchange_modes
                val share = ByteArray(32).also(random::nextBytes)
                ext(0x0033, u16(2 + 2 + 32) + u16(0x001D) + u16(32) + share) // key_share x25519
            }
        }.toByteArray()

        val body = ByteArrayOutputStream().apply {
            write(u16(minOf(maxVersion, TLS12)))
            write(ByteArray(32).also(random::nextBytes))
            write(32)
            write(ByteArray(32).also(random::nextBytes)) // session_id (compatibilidad con middleboxes)
            write(u16(ciphers.size * 2))
            ciphers.forEach { write(u16(it)) }
            write(byteArrayOf(1, 0)) // compresión: null
            write(u16(extensions.size))
            write(extensions)
        }.toByteArray()
        val handshake = byteArrayOf(1) + u24(body.size) + body
        return byteArrayOf(RECORD_HANDSHAKE.toByte(), 0x03, 0x01) + u16(handshake.size) + handshake
    }

    fun readServerResponse(input: InputStream): ServerResponse {
        val handshake = ByteArrayOutputStream()
        var serverVersion: Int? = null
        var selected: Int? = null
        val certificates = mutableListOf<ByteArray>()
        var alert: Int? = null
        var total = 0
        var parsedUpTo = 0

        loop@ while (total < MAX_BYTES) {
            val header = readFully(input, 5) ?: break
            val type = header[0].toInt() and 0xFF
            val length = ((header[3].toInt() and 0xFF) shl 8) or (header[4].toInt() and 0xFF)
            if (length > 18_432) break
            val payload = readFully(input, length) ?: break
            total += 5 + length
            when (type) {
                RECORD_ALERT -> {
                    alert = payload.getOrNull(1)?.toInt()?.and(0xFF)
                    break@loop
                }
                RECORD_CCS -> break@loop // TLS 1.3: tras ServerHello todo va cifrado
                RECORD_HANDSHAKE -> handshake.write(payload)
                else -> break@loop
            }
            // Procesa los mensajes completos acumulados.
            val bytes = handshake.toByteArray()
            var pos = parsedUpTo
            while (pos + 4 <= bytes.size) {
                val msgType = bytes[pos].toInt() and 0xFF
                val msgLen = ((bytes[pos + 1].toInt() and 0xFF) shl 16) or ((bytes[pos + 2].toInt() and 0xFF) shl 8) or (bytes[pos + 3].toInt() and 0xFF)
                if (pos + 4 + msgLen > bytes.size) break
                val body = bytes.copyOfRange(pos + 4, pos + 4 + msgLen)
                when (msgType) {
                    HS_SERVER_HELLO -> {
                        val parsed = parseServerHello(body)
                        serverVersion = parsed.first
                        selected = parsed.second
                        if (selected == TLS13) break@loop
                    }
                    HS_CERTIFICATE -> certificates += parseCertificates(body)
                    HS_SERVER_HELLO_DONE -> break@loop
                }
                pos += 4 + msgLen
            }
            parsedUpTo = pos
        }
        return ServerResponse(serverVersion, selected, certificates, alert)
    }

    private fun parseServerHello(b: ByteArray): Pair<Int?, Int?> {
        if (b.size < 38) return null to null
        val version = u16At(b, 0)
        var pos = 34
        val sessionLen = b[pos].toInt() and 0xFF
        pos += 1 + sessionLen + 2 + 1 // session_id, cipher_suite, compression
        var selected: Int? = null
        if (pos + 2 <= b.size) {
            val extEnd = minOf(b.size, pos + 2 + u16At(b, pos))
            pos += 2
            while (pos + 4 <= extEnd) {
                val type = u16At(b, pos)
                val len = u16At(b, pos + 2)
                if (type == 0x002B && len == 2 && pos + 6 <= extEnd) selected = u16At(b, pos + 4)
                pos += 4 + len
            }
        }
        return version to selected
    }

    private fun parseCertificates(b: ByteArray): List<ByteArray> {
        if (b.size < 3) return emptyList()
        val end = minOf(b.size, 3 + u24At(b, 0))
        var pos = 3
        val result = mutableListOf<ByteArray>()
        while (pos + 3 <= end) {
            val len = u24At(b, pos)
            if (pos + 3 + len > end) break
            result += b.copyOfRange(pos + 3, pos + 3 + len)
            pos += 3 + len
        }
        return result
    }

    private fun readFully(input: InputStream, n: Int): ByteArray? {
        val out = ByteArray(n)
        var read = 0
        while (read < n) {
            val r = try {
                input.read(out, read, n - read)
            } catch (_: SocketTimeoutException) {
                return null
            }
            if (r < 0) return null
            read += r
        }
        return out
    }

    private fun ByteArrayOutputStream.ext(type: Int, data: ByteArray) {
        write(u16(type))
        write(u16(data.size))
        write(data)
    }

    private fun u16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun u24(v: Int) = byteArrayOf((v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    private fun u16At(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
    private fun u24At(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 16) or u16At(b, i + 1)
}
