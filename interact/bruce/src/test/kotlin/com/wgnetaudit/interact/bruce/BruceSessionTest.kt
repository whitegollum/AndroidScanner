// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Instant
import java.time.ZoneOffset

class BruceSettingsTest {
    @Test
    fun `ida y vuelta en JSON`() {
        val s = BruceSettings(baudRate = 9_600, crlf = true, autoConnect = true, consentAccepted = true, userCommands = listOf(UserCommand("SD", "storage list /")))
        assertEquals(s, BruceSettings.decode(BruceSettings.encode(s)))
    }

    @Test
    fun `texto ausente o roto da los valores por defecto`() {
        assertEquals(BruceSettings(), BruceSettings.decode(null))
        assertEquals(BruceSettings(), BruceSettings.decode("{no es json"))
    }

    @Test
    fun `valores fuera de las opciones se corrigen y se ignoran campos desconocidos`() {
        val s = BruceSettings.decode("""{"baudRate":1234,"maxLines":7,"futuro":true,"userCommands":[{"name":"","line":"x"},{"name":"ok","line":"info"}]}""")
        assertEquals(BruceSettings.DEFAULT_BAUD, s.baudRate)
        assertEquals(BruceSettings.DEFAULT_MAX_LINES, s.maxLines)
        assertEquals(listOf(UserCommand("ok", "info")), s.userCommands)
    }

    @Test
    fun `reglas de los comandos propios`() {
        val existing = listOf(UserCommand("Info", "info"))
        assertNull(UserCommands.problem("SD", "storage list /", existing))
        assertEquals(UserCommandProblem.EMPTY_NAME, UserCommands.problem(" ", "info"))
        assertEquals(UserCommandProblem.EMPTY_LINE, UserCommands.problem("x", " "))
        assertEquals(UserCommandProblem.CONTROL_CHARS, UserCommands.problem("x", "info\npower off"))
        assertEquals(UserCommandProblem.DUPLICATE, UserCommands.problem("info", "free", existing))
        assertEquals(UserCommandProblem.NAME_TOO_LONG, UserCommands.problem("a".repeat(41), "info"))
        val full = (1..UserCommands.MAX).map { UserCommand("c$it", "info") }
        assertEquals(UserCommandProblem.TOO_MANY, UserCommands.problem("nuevo", "info", full))
    }
}

class InputHistoryTest {
    @Test
    fun `recorre hacia atras y adelante sin duplicados`() {
        val h = InputHistory()
        listOf("info", "free", "info", " ").forEach(h::add)
        assertEquals(listOf("free", "info"), h.entries)
        assertEquals("info", h.previous())
        assertEquals("free", h.previous())
        assertEquals("free", h.previous())
        assertEquals("info", h.next())
        assertEquals("", h.next())
    }

    @Test
    fun `vacio no devuelve nada y respeta el maximo`() {
        val h = InputHistory(max = 2)
        assertNull(h.previous())
        listOf("a", "b", "c").forEach(h::add)
        assertEquals(listOf("b", "c"), h.entries)
    }
}

class SessionExportTest {
    private val at = Instant.parse("2026-11-20T10:15:30Z")

    @Test
    fun `cabecera y salida`() {
        val info = SessionInfo("Espressif USB JTAG", "303A:1001", 115_200, LineEnding.LF, "wiki-2026-09-04", at, ZoneOffset.UTC)
        val text = SessionExport.render(info, "> info\nVersion 1.10\n# ", "1.10.0")
        assertTrue(text.startsWith("# WGnetAudit 1.10.0 - Bruce serial session\n"))
        assertTrue("# Exported: 2026-11-20 10:15:30 Z\n" in text)
        assertTrue("# Device: Espressif USB JTAG (303A:1001)\n" in text)
        assertTrue("# Serial: 115200 8N1, line ending LF\n" in text)
        assertTrue(text.endsWith("> info\nVersion 1.10\n# \n"))
    }

    @Test
    fun `nombre de fichero con fecha`() =
        assertEquals("bruce-session-20261120-101530.txt", SessionExport.fileName(at, ZoneOffset.UTC))

    @Test
    fun `busqueda sin distinguir mayusculas`() {
        assertEquals(listOf("Version 1.10", "version"), matchingLines("Version 1.10\nfree\nversion", "VERSION"))
        assertEquals(emptyList<String>(), matchingLines("abc", " "))
    }
}
