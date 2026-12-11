// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class BruceCatalogTest {
    private val catalog = BruceCatalog.DEFAULT

    @Test
    fun `catalogo versionado con fuente y sin ids repetidos`() {
        assertEquals("wiki-2026-09-04", catalog.version)
        assertTrue(catalog.source.startsWith("https://"))
        assertEquals(catalog.commands.size, catalog.commands.map { it.id }.toSet().size)
    }

    @Test
    fun `todas las categorias tienen comandos`() {
        BruceCategory.entries.forEach { assertTrue(catalog.byCategory(it).isNotEmpty(), it.name) }
    }

    @Test
    fun `los comandos que cambian el dispositivo piden confirmacion`() {
        listOf("power", "factory_reset", "storage_remove").forEach { assertTrue(catalog[it]!!.confirm, it) }
        assertFalse(catalog["info"]!!.confirm)
    }

    @Test
    fun `sintaxis legible con opcionales entre corchetes`() {
        assertEquals("ir tx <protocol> <address> <value>", catalog["ir_tx"]!!.syntax)
        assertEquals("ir rx [seconds]", catalog["ir_rx"]!!.syntax)
    }

    @Test
    fun `rechaza modelos mal formados`() {
        assertThrows<IllegalArgumentException> {
            BruceCommand("x", BruceCategory.SYSTEM, "x", listOf(BruceArg("a", ArgKind.TEXT), BruceArg("b")))
        }
        assertThrows<IllegalArgumentException> {
            BruceCommand("x", BruceCategory.SYSTEM, "x", listOf(BruceArg("a", optional = true), BruceArg("b")))
        }
        assertThrows<IllegalArgumentException> {
            BruceCatalog("v", "s", listOf(BruceCommand("a", BruceCategory.SYSTEM, "a"), BruceCommand("a", BruceCategory.SYSTEM, "b")))
        }
    }
}

class BruceEncoderTest {
    private val catalog = BruceCatalog.DEFAULT

    private fun line(id: String, vararg values: String) =
        (BruceEncoder.encode(catalog[id]!!, values.toList()) as Encoded.Line).text

    private fun problems(id: String, vararg values: String) =
        (BruceEncoder.encode(catalog[id]!!, values.toList()) as Encoded.Invalid).errors.map { it.problem }

    @Test
    fun `sin argumentos`() = assertEquals("info", line("info"))

    @Test
    fun `argumentos en orden y recortados`() {
        assertEquals("ir tx NEC 04000000 08000000", line("ir_tx", " NEC", "04000000 ", "08000000"))
        assertEquals("subghz tx 445533 433920000 174 10", line("subghz_tx", "445533", "433920000", "174", "10"))
    }

    @Test
    fun `opcionales omitidos por el final`() {
        assertEquals("ir rx", line("ir_rx"))
        assertEquals("ir rx 30", line("ir_rx", "30"))
        assertEquals("settings", line("settings", "", ""))
        assertEquals("settings RfModule 1", line("settings", "RfModule", "1"))
        assertEquals(listOf(ArgProblem.GAP), problems("settings", "", "1"))
    }

    @Test
    fun `texto libre admite espacios`() = assertEquals("say My name is Bruce", line("say", "My name is Bruce"))

    @Test
    fun `valida tipos y rangos`() {
        assertEquals(listOf(ArgProblem.MISSING), problems("storage_read", ""))
        assertEquals(listOf(ArgProblem.HAS_SPACES), problems("storage_read", "mi fichero.sub"))
        assertEquals(listOf(ArgProblem.NOT_A_NUMBER), problems("ir_rx", "diez"))
        assertEquals(listOf(ArgProblem.OUT_OF_RANGE), problems("tone", "0", "100"))
        assertEquals(listOf(ArgProblem.NOT_HEX), problems("ir_tx", "NEC", "zz", "08"))
        assertEquals(listOf(ArgProblem.NOT_A_CHOICE), problems("power", "explode"))
        assertEquals("ir tx NEC 0x04 08", line("ir_tx", "NEC", "0x04", "08"))
    }

    @Test
    fun `un argumento no puede colar otro comando`() {
        assertEquals(listOf(ArgProblem.CONTROL_CHARS), problems("say", "hola\nfactory_reset"))
        assertNull(BruceEncoder.freeLine("info\rpower off"))
        assertNotNull(BruceEncoder.freeLine("storage list /"))
    }

    @Test
    fun `fin de linea al enmarcar`() {
        assertEquals("info\n", String(BruceEncoder.frame("info", LineEnding.LF)))
        assertEquals("info\r\n", String(BruceEncoder.frame("info", LineEnding.CRLF)))
    }
}

class BruceLineSplitterTest {
    @Test
    fun `trocea con LF, CRLF y CR sueltos aunque lleguen partidos`() {
        val s = BruceLineSplitter()
        assertEquals(emptyList<BruceLine>(), s.feed("Bru"))
        assertEquals(listOf(BruceLine("Bruce v1")), s.feed("ce v1\r"))
        assertEquals(emptyList<BruceLine>(), s.feed("\n"))
        assertEquals(listOf(BruceLine("a"), BruceLine("b")), s.feed("a\nb\r"))
        assertEquals("", s.pending)
    }

    @Test
    fun `lo que no acaba en salto queda pendiente`() {
        val s = BruceLineSplitter()
        s.feed("ok\n# ")
        assertEquals("# ", s.pending)
    }

    @Test
    fun `aplica retrocesos`() {
        val s = BruceLineSplitter()
        assertEquals(listOf(BruceLine("help")), s.feed("helx\bp\n"))
    }

    @Test
    fun `marca el eco del comando enviado, tambien tras un prompt, una sola vez`() {
        val s = BruceLineSplitter()
        s.sent("info")
        s.sent("free")
        assertEquals(
            listOf(BruceLine("info", echo = true), BruceLine("Version 1.10"), BruceLine("# free", echo = true), BruceLine("info")),
            s.feed("info\nVersion 1.10\n# free\ninfo\n"),
        )
    }

    @Test
    fun `flujo de lineas emite lo pendiente al cerrarse`() = runTest {
        val lines = flowOf("uno\ndo", "s\ntres").bruceLines().toList()
        assertEquals(listOf("uno", "dos", "tres"), lines.map { it.text })
    }
}
