// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import kotlin.random.Random

/**
 * Fuzzing de los analizadores de respuestas de red (SPEC-001 NFR-07, §10): con entradas aleatorias,
 * truncadas o mutadas nunca deben lanzar nada (o solo las excepciones de formato previstas).
 */
class FingerprintFuzzTest {
    private val random = Random(20261115)
    private val db = SignatureDb.default

    /** Mezcla bytes aleatorios con prefijos plausibles para llegar más hondo en los analizadores. */
    private fun sample(prefixes: List<ByteArray>): ByteArray {
        val base = if (random.nextBoolean()) prefixes.random(random) else ByteArray(0)
        val noise = random.nextBytes(random.nextInt(0, 400))
        val bytes = base + noise
        // Mutaciones: cortar o cambiar bytes sueltos.
        repeat(random.nextInt(0, 4)) { if (bytes.isNotEmpty()) bytes[random.nextInt(bytes.size)] = random.nextInt(256).toByte() }
        return bytes.copyOf(random.nextInt(0, bytes.size + 1))
    }

    private val tlsPrefixes = listOf(
        byteArrayOf(22, 3, 3, 0, 60, 2, 0, 0, 56, 3, 3),
        byteArrayOf(22, 3, 1, 0x40, 0, 11, 0, 0x3F, 0xF0.toByte()),
        byteArrayOf(21, 3, 3, 0, 2, 2, 40),
        byteArrayOf(20, 3, 3, 0, 1, 1),
    )

    @Test
    fun `respuestas tls aleatorias`() {
        repeat(20_000) {
            TlsHello.readServerResponse(ByteArrayInputStream(sample(tlsPrefixes)))
        }
    }

    @Test
    fun `decodificadores binarios`() {
        val smbPrefix = ByteArray(4 + 64 + 8).also { it[4] = 0xFE.toByte(); it[5] = 'S'.code.toByte(); it[6] = 'M'.code.toByte(); it[7] = 'B'.code.toByte() }
        repeat(20_000) {
            BinaryDecoders.smb2(sample(listOf(smbPrefix)))
            BinaryDecoders.rfbSecurity(sample(listOf(byteArrayOf(3, 1, 2, 16))))
        }
    }

    @Test
    fun `matcher y analizador http con texto hostil`() {
        val prefixes = listOf("HTTP/1.1 200 OK\r\nServer: ", "SSH-2.0-", "220 ", "RTSP/1.0 200 OK\r\n", "<title>", "\u0000\u0000\u0000\n5.5.5-").map { it.toByteArray(Charsets.ISO_8859_1) }
        repeat(5_000) {
            val text = String(sample(prefixes), Charsets.ISO_8859_1)
            db.probes.forEach { db.match(it, text, budgetNanos = 5_000_000L) }
            HttpAnalyzer.analyze(text, secure = random.nextBoolean())
            HttpAnalyzer.extras(text)
        }
    }
}
