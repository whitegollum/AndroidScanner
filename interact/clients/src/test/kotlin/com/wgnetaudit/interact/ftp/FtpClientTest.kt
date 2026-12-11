// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.ftp

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.FakeServer
import com.wgnetaudit.interact.LAN_HOST
import com.wgnetaudit.interact.LoopbackSockets
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.ServerConn
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket

class FtpClientTest {
    /** Abre un puerto de datos, lo anuncia con EPSV y envía [payload] cuando llega la orden. */
    private fun ServerConn.passiveTransfer(command: String, payload: ByteArray) {
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { data ->
            expect("EPSV")
            send("229 Entering Extended Passive Mode (|||${data.localPort}|)")
            data.accept().use { conn ->
                expect(command)
                send("150 Opening data connection")
                conn.getOutputStream().write(payload)
            }
            send("226 Transfer complete")
        }
    }

    private fun ServerConn.login(feat: List<String>) {
        send("220-Bienvenido")
        send("220 vsFTPd 3.0.3")
        expect("USER anonymous")
        send("331 Please specify the password.")
        expect("PASS ")
        send("230 Login successful.")
        expect("FEAT")
        send("211-Features:")
        feat.forEach { send(" $it") }
        send("211 End")
        if (feat.any { it.startsWith("UTF8") }) {
            expect("OPTS UTF8 ON")
            send("200 Always in UTF8 mode.")
        }
        expect("SYST")
        send("215 UNIX Type: L8")
        expect("TYPE I")
        send("200 Switching to Binary mode.")
        expect("PWD")
        send("257 \"/\" is the current directory")
    }

    @Test
    fun `sesion anonima, listado mlsd, cambio de carpeta y descarga`() {
        val server = FakeServer { c ->
            c.login(listOf("EPSV", "MLSD", "UTF8"))
            c.passiveTransfer("MLSD", "type=dir;modify=20250101120000; pub\r\ntype=file;size=12; leeme.txt\r\ntype=cdir; .\r\n".toByteArray())
            c.expect("CWD pub")
            c.send("250 Directory successfully changed.")
            c.expect("PWD")
            c.send("257 \"/pub\"")
            c.passiveTransfer("RETR leeme.txt", "hola mundo\r\n".toByteArray())
            c.expect("QUIT")
            c.send("221 Goodbye.")
        }
        server.use {
            val ftp = FtpClient(LAN_HOST, server.port, sockets = LoopbackSockets)
            ftp.connect()
            assertEquals("Bienvenido\nvsFTPd 3.0.3", ftp.banner)
            ftp.login("anonymous", "")
            assertEquals("UNIX Type: L8", ftp.system)
            val entries = ftp.list()
            assertEquals(listOf("pub", "leeme.txt"), entries.map { it.name })
            assertEquals(FtpEntry.Type.DIRECTORY, entries[0].type)
            assertEquals(12L, entries[1].size)
            assertEquals("/pub", ftp.changeDirectory("pub"))
            val out = ByteArrayOutputStream()
            assertEquals(12L, ftp.retrieve("leeme.txt", out))
            assertEquals("hola mundo\r\n", out.toString(Charsets.UTF_8.name()))
            ftp.quit()
            server.finish()
        }
    }

    @Test
    fun `una descarga que supera el limite se corta`() {
        val server = FakeServer { c ->
            c.login(emptyList())
            runCatching { c.passiveTransfer("RETR grande.bin", ByteArray(100_000)) }
        }
        server.use {
            val ftp = FtpClient(LAN_HOST, server.port, sockets = LoopbackSockets)
            ftp.connect()
            ftp.login("anonymous", "")
            assertThrows<ProtocolException> { ftp.retrieve("grande.bin", ByteArrayOutputStream(), maxBytes = 1000) }
        }
    }

    @Test
    fun `contrasena incorrecta`() {
        val server = FakeServer { c ->
            c.send("220 ready")
            c.expect("USER admin")
            c.send("331 Password required")
            c.expect("PASS mala")
            c.send("530 Login incorrect.")
        }
        server.use {
            val ftp = FtpClient(LAN_HOST, server.port, sockets = LoopbackSockets)
            ftp.connect()
            val e = assertThrows<FtpCommandException> { ftp.login("admin", "mala") }
            assertEquals(530, e.reply.code)
            server.finish()
        }
    }

    @Test
    fun `rechaza saltos de linea y destinos fuera de la red local`() {
        val server = FakeServer { c -> c.send("220 ready") }
        server.use {
            val ftp = FtpClient(LAN_HOST, server.port, sockets = LoopbackSockets)
            ftp.connect()
            assertThrows<IllegalArgumentException> { ftp.login("anonymous\r\nDELE x", "") }
        }
        assertThrows<IllegalArgumentException> { FtpClient(Ipv4Address.parse("8.8.8.8")) }
    }

    @Test
    fun `parsers de respuestas`() {
        assertEquals("/ruta con \"comillas\"", FtpClient.parsePwd("\"/ruta con \"\"comillas\"\"\" is current"))
        assertNull(FtpClient.parsePwd("sin comillas"))
        assertEquals(6446, FtpClient.parseEpsv("Entering Extended Passive Mode (|||6446|)"))
        assertNull(FtpClient.parseEpsv("Entering Extended Passive Mode (|||99999|)"))
        assertEquals(19 * 256 + 137, FtpClient.parsePasv("Entering Passive Mode (8,8,8,8,19,137)."))
        assertNull(FtpClient.parsePasv("Entering Passive Mode (1,2,3,4,300,1)"))
        assertEquals(230, FtpClient.parseCode("230 ok"))
        assertNull(FtpClient.parseCode("23x ok"))
    }
}
