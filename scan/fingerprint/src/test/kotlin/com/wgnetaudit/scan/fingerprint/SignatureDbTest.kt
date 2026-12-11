// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.CertificateInfo
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.discovery.TlsInfo
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory
import org.junit.jupiter.api.assertThrows

private val lenientJson = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }

class SignatureDbTest {
    private val db = SignatureDb.default

    /** §10 "Regresión de firmas": cada firma casa con su propio ejemplo. */
    @TestFactory
    fun `cada firma casa con su ejemplo`(): List<DynamicTest> {
        val text = SignatureDb::class.java.getResourceAsStream("services.v1.json")!!.bufferedReader().readText()
        val file = lenientJson.decodeFromString(SignatureFile.serializer(), text)
        return file.probes.flatMap { probe ->
            probe.matches.map { def ->
                DynamicTest.dynamicTest("${probe.id}: ${def.pattern.take(50)}") {
                    val match = Matcher(def).match(def.example, 1_000_000_000L)
                    assertNotNull(match, "No casa con su ejemplo")
                    def.cpe?.let { assertTrue(match!!.fingerprint.cpe.single().startsWith("cpe:2.3:a:")) }
                }
            }
        }
    }

    @Test
    fun `base de firmas razonable y sin sondas intrusivas`() {
        assertTrue(db.probes.sumOf { it.matchers.size } >= 120)
        assertNotNull(db.bannerProbe)
        assertTrue(db.probesFor(80).any { it.id == "http-get" })
        assertThrows<IllegalArgumentException> {
            SignatureDb.parse("""{"version":1,"probes":[{"id":"x","intrusiveness":"high"}]}""")
        }
    }

    @Test
    fun `expande versiones, cpe y sistema operativo`() {
        val match = db.match(db.bannerProbe!!, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")!!.fingerprint
        assertEquals("OpenSSH", match.product)
        assertEquals("8.9p1", match.version)
        assertEquals("Ubuntu Linux", match.os)
        assertEquals(listOf("cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*"), match.cpe)
    }

    @Test
    fun `grupo vacio en cpe se convierte en comodin`() {
        val fp = db.match(db.probe("http-get")!!, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.62\r\n\r\n")!!.fingerprint
        assertEquals("Apache httpd", fp.product)
        assertEquals("cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*", fp.cpe.single())
    }

    @Test
    fun `una expresion costosa no cuelga el matcher (ReDoS)`() {
        // El guardián corta por tiempo cualquier evaluación larga, sea cual sea el patrón.
        val start = System.nanoTime()
        assertThrows<RegexTimeoutException> { SafeRegex.find(Regex("""(\w+\s?)*z"""), "a".repeat(200_000), 0L) }
        assertNotNull(SafeRegex.find(Regex("b"), "ab", 50_000_000L))
        assertTrue(System.nanoTime() - start < 2_000_000_000L)
    }
}

class DecodersTest {
    @Test
    fun `dialecto smb2`() {
        val r = ByteArray(4 + 64 + 8)
        r[4] = 0xFE.toByte(); r[5] = 'S'.code.toByte(); r[6] = 'M'.code.toByte(); r[7] = 'B'.code.toByte()
        r[4 + 64 + 2] = 0x01 // signing enabled, no required
        r[4 + 64 + 4] = 0x02; r[4 + 64 + 5] = 0x03 // 0x0302
        val fp = BinaryDecoders.smb2(r)!!
        assertEquals("3.0.2", fp.version)
        assertEquals("firma no obligatoria", fp.extraInfo)
    }

    @Test
    fun `tipos de seguridad vnc`() {
        val fp = BinaryDecoders.rfbSecurity(byteArrayOf(2, 1, 2))!!
        assertEquals("seguridad: 1 (None), 2 (VNC Authentication)", fp.extraInfo)
        assertNull(BinaryDecoders.rfbSecurity(byteArrayOf(0)))
    }

    @Test
    fun `http generico`() {
        val fp = HttpAnalyzer.analyze("HTTP/1.1 401 Unauthorized\r\nServer: MyCam/2.1\r\nWWW-Authenticate: Basic realm=\"IPCam\"\r\n\r\n<title>Login</title>", false)!!
        assertEquals("MyCam", fp.product)
        assertEquals("2.1", fp.version)
        assertEquals("título «Login» · pide usuario: «IPCam»", fp.extraInfo)
        assertNull(HttpAnalyzer.analyze("SSH-2.0-x", false))
    }
}

class ServiceFingerprinterTest {
    private val ip = Ipv4Address.parse("192.168.1.6")

    private class FakeConnector(private val responses: Map<Int, (ByteArray?) -> Exchange?>) : ServiceConnector {
        val calls = mutableListOf<Pair<Int, Boolean>>()
        override fun exchange(host: Ipv4Address, port: Int, tls: Boolean, bannerWaitMs: Int, payload: ByteArray?): Exchange? {
            calls += port to tls
            return responses[port]?.invoke(payload)
        }
    }

    private fun text(s: String) = s.toByteArray(Charsets.ISO_8859_1)

    @Test
    fun `ssh por banner`() {
        val connector = FakeConnector(mapOf(22 to { _ -> Exchange(text("SSH-2.0-dropbear_2020.81\r\n"), ByteArray(0)) }))
        val fp = ServiceFingerprinter(connector, { _, _ -> null }, 500).identify(ip, 22, "ssh")!!
        assertEquals("Dropbear SSH", fp.product)
        assertEquals("2020.81", fp.version)
        assertEquals(1, connector.calls.size, "Una sola conexión basta")
    }

    @Test
    fun `https con tls y cabecera server`() {
        val tls = TlsInfo("TLS 1.2", false, listOf("TLS 1.0"), CertificateInfo("nas", "nas", 0, 1, true, "RSA", 2048, "SHA256withRSA"))
        val connector = FakeConnector(mapOf(443 to { _ -> Exchange(ByteArray(0), text("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n<title>TrueNAS</title>")) }))
        val fp = ServiceFingerprinter(connector, { _, _ -> tls }, 500).identify(ip, 443, "https")!!
        assertEquals("https", fp.service)
        assertEquals("nginx", fp.product)
        assertEquals("título «TrueNAS»", fp.extraInfo)
        assertEquals(tls, fp.tls)
        assertEquals(listOf(443 to true), connector.calls)
    }

    @Test
    fun `vnc con continuacion de tipos de seguridad`() {
        val connector = FakeConnector(mapOf(5900 to { payload ->
            if (payload == null) Exchange(text("RFB 003.008\n"), ByteArray(0)) else Exchange(text("RFB 003.008\n"), byteArrayOf(1, 1))
        }))
        val fp = ServiceFingerprinter(connector, { _, _ -> null }, 500).identify(ip, 5900, "vnc")!!
        assertEquals("VNC", fp.product)
        assertTrue(fp.extraInfo!!.contains("1 (None)"))
    }

    @Test
    fun `puerto desconocido que habla http usa el respaldo generico`() {
        val connector = FakeConnector(mapOf(12345 to { payload ->
            if (payload == null) Exchange(ByteArray(0), ByteArray(0)) else Exchange(ByteArray(0), text("HTTP/1.0 200 OK\r\nServer: CustomDevice/3.4\r\n\r\n"))
        }))
        val fp = ServiceFingerprinter(connector, { _, _ -> null }, 500).identify(ip, 12345, null)!!
        assertEquals("CustomDevice", fp.product)
        assertEquals(Confidence.MEDIUM, fp.confidence)
    }

    @Test
    fun `no toca impresoras raw ni adb`() {
        val connector = FakeConnector(emptyMap())
        val fingerprinter = ServiceFingerprinter(connector, { _, _ -> error("no") }, 500)
        assertNull(fingerprinter.identify(ip, 9100, "jetdirect"))
        assertNull(fingerprinter.identify(ip, 5555, "adb"))
        assertTrue(connector.calls.isEmpty())
    }

    @Test
    fun `tipo de dispositivo desde la firma`() {
        val connector = FakeConnector(mapOf(80 to { _ -> Exchange(ByteArray(0), text("HTTP/1.1 200 OK\r\nServer: HP HTTP Server; HP LaserJet M28w; Serial\r\n\r\n")) }))
        val fp = ServiceFingerprinter(connector, { _, _ -> null }, 500).identify(ip, 80, "http")!!
        assertEquals(DeviceType.PRINTER, fp.deviceType)
        assertFalse(fp.evidence.isNullOrEmpty())
    }
}
