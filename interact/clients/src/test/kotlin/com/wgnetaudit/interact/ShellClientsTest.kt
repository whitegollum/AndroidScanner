// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.shell.AnsiStripper
import com.wgnetaudit.interact.shell.SshClient
import com.wgnetaudit.interact.shell.SshHostKey
import com.wgnetaudit.interact.shell.TelnetClient
import com.wgnetaudit.interact.shell.TelnetNegotiator
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.DO
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.DONT
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.ECHO
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.IAC
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.SB
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.SE
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.TTYPE
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.WILL
import com.wgnetaudit.interact.shell.TelnetNegotiator.Companion.WONT
import com.wgnetaudit.interact.shell.TerminalBuffer
import com.wgnetaudit.interact.shell.Utf8Chunks
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.security.MessageDigest
import java.util.Base64
import kotlin.random.Random

private fun bytes(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }

class TelnetNegotiatorTest {
    @Test
    fun `acepta eco y sga del servidor, rechaza el resto y no entra en bucles`() {
        val n = TelnetNegotiator()
        val r = n.feed(bytes(IAC, WILL, ECHO, IAC, WILL, 3, IAC, WILL, 31) + "hola".toByteArray())
        assertArrayEquals(bytes(IAC, DO, ECHO, IAC, DO, 3, IAC, DONT, 31), r.reply)
        assertEquals("hola", String(r.data))
        assertTrue(n.serverEcho)
        // Repetir la misma oferta no genera respuesta.
        assertEquals(0, n.feed(bytes(IAC, WILL, ECHO)).reply.size)
        assertArrayEquals(bytes(IAC, DONT, ECHO), n.feed(bytes(IAC, WONT, ECHO)).reply)
        assertFalse(n.serverEcho)
        assertEquals(0, n.feed(bytes(IAC, WONT, ECHO)).reply.size)
    }

    @Test
    fun `anuncia el terminal DUMB y rechaza opciones locales desconocidas`() {
        val n = TelnetNegotiator()
        assertArrayEquals(bytes(IAC, WILL, TTYPE, IAC, WONT, 5), n.feed(bytes(IAC, DO, TTYPE, IAC, DO, 5)).reply)
        val sb = n.feed(bytes(IAC, SB, TTYPE, 1, IAC, SE)).reply
        assertArrayEquals(bytes(IAC, SB, TTYPE, 0) + "DUMB".toByteArray() + bytes(IAC, SE), sb)
    }

    @Test
    fun `IAC duplicado es un dato y una orden puede llegar partida`() {
        val n = TelnetNegotiator()
        assertArrayEquals(bytes('a'.code, 255, 'b'.code), n.feed(bytes('a'.code, IAC, IAC, 'b'.code)).data)
        assertEquals(0, n.feed(bytes(IAC)).reply.size)
        assertEquals(0, n.feed(bytes(WILL)).reply.size)
        assertArrayEquals(bytes(IAC, DO, ECHO), n.feed(bytes(ECHO)).reply)
    }

    @Test
    fun `datos aleatorios no rompen la negociacion ni la limpieza`() {
        val random = Random(17)
        val n = TelnetNegotiator()
        val ansi = AnsiStripper()
        val utf8 = Utf8Chunks()
        repeat(2_000) {
            val chunk = random.nextBytes(random.nextInt(1, 64))
            val r = n.feed(chunk)
            ansi.feed(utf8.decode(r.data))
        }
    }
}

class TerminalTextTest {
    @Test
    fun `quita colores, titulos y retornos de carro aunque lleguen partidos`() {
        val a = AnsiStripper()
        assertEquals("rojo normal\n", a.feed("\u001B[1;31mrojo\u001B[0m normal\r\n"))
        assertEquals("ab", a.feed("a\u001B[3") + a.feed("2mb"))
        assertEquals("x", a.feed("\u001B]0;titulo\u0007x"))
        assertEquals("y", a.feed("\u001B]2;t\u001B\\y"))
        assertEquals("z\tq", a.feed("\u0007z\tq\u0000"))
    }

    @Test
    fun `utf8 partido entre lecturas`() {
        val u = Utf8Chunks()
        val ene = "ñ".toByteArray()
        assertEquals("a", u.decode(byteArrayOf('a'.code.toByte(), ene[0])))
        assertEquals("ñb", u.decode(byteArrayOf(ene[1], 'b'.code.toByte())))
    }

    @Test
    fun `retrocesos y limite de lineas`() {
        val b = TerminalBuffer(maxLines = 2)
        assertEquals("ab", b.append("abc\b"))
        assertEquals("ab\n", b.append("\n\b"))
        b.append("1\n2\n3\n")
        assertEquals("2\n3\n", b.toString())
    }
}

class TelnetClientTest {
    @Test
    fun `sesion completa con eco del servidor`() {
        FakeServer { conn ->
            val out = conn.socket.getOutputStream()
            out.write(bytes(IAC, WILL, ECHO) + "login: ".toByteArray())
            out.flush()
            val input = conn.socket.getInputStream()
            val reply = ByteArray(3).also { input.read(it) }
            check(reply.contentEquals(bytes(IAC, DO, ECHO))) { "Respuesta inesperada" }
            conn.expect("root")
            out.write("\u001B[32m# \u001B[0m".toByteArray())
            out.flush()
        }.use { server ->
            TelnetClient(LoopbackSockets).connect(LAN_HOST, server.port).use { s ->
                assertEquals("login: ", s.read())
                s.send("root")
                assertFalse(s.localEcho)
                assertEquals("# ", s.read())
            }
            server.finish()
        }
    }

    @Test
    fun `solo LAN y sin saltos de linea`() {
        assertThrows<IllegalArgumentException> { TelnetClient(LoopbackSockets).connect(Ipv4Address.parse("8.8.8.8"), 23) }
        FakeServer { it.socket.getInputStream().read() }.use { server ->
            TelnetClient(LoopbackSockets).connect(LAN_HOST, server.port).use { s ->
                assertTrue(s.localEcho)
                assertThrows<IllegalArgumentException> { s.send("ls\nrm -rf /") }
                assertThrows<IllegalArgumentException> { s.sendControl(200) }
            }
        }
    }
}

class SshClientTest {
    @Test
    fun `huella sha256 al estilo de OpenSSH y tipo de clave`() {
        val name = "ssh-ed25519".toByteArray()
        val blob = byteArrayOf(0, 0, 0, name.size.toByte()) + name + ByteArray(36) { it.toByte() }
        val key = SshHostKey.of(blob)
        assertEquals("ssh-ed25519", key.type)
        val expected = "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(blob))
        assertEquals(expected, key.fingerprint)
        assertEquals("?", SshHostKey.of(byteArrayOf(0, 0, 0, 99, 1)).type)
    }

    @Test
    fun `valida destino y usuario y falla limpio ante un servidor que no es SSH`() {
        val client = SshClient(LoopbackSockets, timeoutMs = 2_000)
        assertThrows<IllegalArgumentException> { client.connect(Ipv4Address.parse("1.1.1.1"), 22, "root", "x") { true } }
        assertThrows<IllegalArgumentException> { client.connect(LAN_HOST, 22, " ", "x") { true } }
        FakeServer { it.send("HTTP/1.1 400 Bad Request") }.use { server ->
            var asked = false
            assertThrows<IOException> { client.connect(LAN_HOST, server.port, "root", "x") { asked = true; true } }
            assertFalse(asked, "No se llega a pedir la clave")
        }
    }
}
