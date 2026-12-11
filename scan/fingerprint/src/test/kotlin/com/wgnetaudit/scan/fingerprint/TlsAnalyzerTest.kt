// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import com.wgnetaudit.core.common.net.Ipv4Address
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

/**
 * Prueba el ClientHello propio contra servidores TLS reales de la JVM (JSSE) en loopback,
 * con un certificado autofirmado generado con `keytool` para la ocasión.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class TlsAnalyzerTest {
    private lateinit var context: SSLContext
    private val servers = mutableListOf<SSLServerSocket>()
    private val loopback = Ipv4Address.parse("127.0.0.1")

    @BeforeAll
    fun createCertificate() {
        val dir = Files.createTempDirectory("wgtls").toFile()
        val keystore = File(dir, "test.p12")
        val keytool = File(System.getProperty("java.home"), "bin/keytool" + if (File.separatorChar == '\\') ".exe" else "")
        val process = ProcessBuilder(
            keytool.path, "-genkeypair", "-alias", "srv", "-keyalg", "RSA", "-keysize", "2048",
            "-dname", "CN=wgnetaudit-test, O=Lab", "-validity", "2", "-storetype", "PKCS12",
            "-keystore", keystore.path, "-storepass", "changeit", "-keypass", "changeit",
        ).redirectErrorStream(true).start()
        check(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0) { process.inputStream.bufferedReader().readText() }
        val ks = KeyStore.getInstance("PKCS12").apply { keystore.inputStream().use { load(it, "changeit".toCharArray()) } }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, "changeit".toCharArray()) }
        context = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
    }

    @AfterAll
    fun stop() = servers.forEach { it.close() }

    private fun startServer(vararg protocols: String): Int {
        val server = context.serverSocketFactory.createServerSocket(0, 50, InetAddress.getLoopbackAddress()) as SSLServerSocket
        server.enabledProtocols = protocols
        servers += server
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val client = try {
                    server.accept() as SSLSocket
                } catch (_: Exception) {
                    break
                }
                thread(isDaemon = true) {
                    try {
                        client.soTimeout = 3000
                        client.startHandshake()
                        client.inputStream.read()
                    } catch (_: Exception) {
                        // los ClientHello de sondeo nunca completan el handshake
                    } finally {
                        client.close()
                    }
                }
            }
        }
        return server.localPort
    }

    @Test
    fun `servidor tls 1_3 y 1_2`() {
        val port = startServer("TLSv1.3", "TLSv1.2")
        val info = TlsAnalyzer(2000, 3000).analyze(loopback, port)!!
        assertEquals("TLS 1.3", info.negotiatedVersion)
        assertTrue(info.supportsTls13)
        val cert = info.certificate!!
        assertEquals("wgnetaudit-test", cert.subject)
        assertTrue(cert.selfSigned)
        assertEquals("RSA", cert.keyAlgorithm)
        assertEquals(2048, cert.keyBits)
        assertFalse(cert.isExpired(System.currentTimeMillis()))
    }

    @Test
    fun `servidor solo tls 1_2 da el certificado por el handshake en claro`() {
        val port = startServer("TLSv1.2")
        val info = TlsAnalyzer(2000, 3000, certificateFallback = { _, _ -> error("No debe hacer falta el respaldo") })
            .analyze(loopback, port)!!
        assertEquals("TLS 1.2", info.negotiatedVersion)
        assertFalse(info.supportsTls13)
        assertEquals("wgnetaudit-test", info.certificate!!.subject)
    }

    @Test
    fun `servidor solo tls 1_3 obtiene el certificado por el respaldo`() {
        val port = startServer("TLSv1.3")
        val info = TlsAnalyzer(2000, 3000).analyze(loopback, port)!!
        assertTrue(info.supportsTls13)
        assertEquals("wgnetaudit-test", info.certificate?.subject)
    }

    @Test
    fun `puerto que no habla tls`() {
        ServerSocket(0, 50, InetAddress.getLoopbackAddress()).use { plain ->
            thread(isDaemon = true) {
                try {
                    plain.accept().use { it.getOutputStream().write("SSH-2.0-OpenSSH_9.6\r\n".toByteArray()) }
                    plain.accept().use { it.getOutputStream().write("SSH-2.0-OpenSSH_9.6\r\n".toByteArray()) }
                } catch (_: Exception) {
                    // cerrado
                }
            }
            assertNull(TlsAnalyzer(1000, 1000).analyze(loopback, plain.localPort))
        }
    }

    @Test
    fun `nombre comun del certificado`() {
        assertEquals("router.local", TlsAnalyzer.commonName("CN=router.local,O=ACME"))
        assertEquals("a,b", TlsAnalyzer.commonName("O=X,CN=a\\,b"))
        assertEquals("O=Solo", TlsAnalyzer.commonName("O=Solo"))
    }
}
