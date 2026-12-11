// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Construye un paquete: cabecera, longitud total, código y campos de 16 bits big-endian. */
private fun packet(op: Int, vararg fields: Int, tail: ByteArray = ByteArray(0)): ByteArray {
    val body = fields.flatMap { listOf(((it shr 8) and 0xFF).toByte(), (it and 0xFF).toByte()) }.toByteArray() + tail
    val len = 3 + body.size
    return byteArrayOf(0xAA.toByte(), len.toByte(), op.toByte()) + body
}

private fun info(w: Int, h: Int, rot: Int) =
    byteArrayOf(0xAA.toByte(), 8, 99, (w shr 8).toByte(), w.toByte(), (h shr 8).toByte(), h.toByte(), rot.toByte())

class MirrorCodecTest {
    @Test
    fun `operaciones de dibujo`() {
        assertEquals(MirrorOp.FillScreen(0x001F), MirrorCodec.decode(packet(0, 0x001F)))
        assertEquals(MirrorOp.Rect(10, 20, 30, 40, 0xF800, fill = true), MirrorCodec.decode(packet(2, 10, 20, 30, 40, 0xF800)))
        assertEquals(MirrorOp.RoundRect(1, 2, 3, 4, 5, 6, fill = false), MirrorCodec.decode(packet(3, 1, 2, 3, 4, 5, 6)))
        assertEquals(MirrorOp.Circle(5, 6, 7, 8, fill = true), MirrorCodec.decode(packet(6, 5, 6, 7, 8)))
        assertEquals(MirrorOp.Triangle(1, 2, 3, 4, 5, 6, 7, fill = false), MirrorCodec.decode(packet(7, 1, 2, 3, 4, 5, 6, 7)))
        assertEquals(MirrorOp.Line(0, 0, 239, 134, 0xFFFF), MirrorCodec.decode(packet(11, 0, 0, 239, 134, 0xFFFF)))
        assertEquals(MirrorOp.FastLine(3, 4, 50, 9, vertical = false), MirrorCodec.decode(packet(21, 3, 4, 50, 9)))
        assertEquals(MirrorOp.Arc(50, 50, 20, 15, 0, 270, 0x07E0), MirrorCodec.decode(packet(12, 50, 50, 20, 15, 0, 270, 0x07E0, 0)))
        assertEquals(MirrorOp.Info(ScreenInfo(240, 135, 1)), MirrorCodec.decode(info(240, 135, 1)))
    }

    @Test
    fun `coordenadas negativas con signo y colores sin signo`() {
        assertEquals(MirrorOp.Rect(-5, -1, 10, 10, 0xFFFF, fill = false), MirrorCodec.decode(packet(1, 0xFFFB, 0xFFFF, 10, 10, 0xFFFF)))
    }

    @Test
    fun `texto con alineacion`() {
        val p = packet(14, 120, 60, 2, 0xFFFF, 0x0000, tail = "Bruce".toByteArray())
        assertEquals(MirrorOp.Text(120, 60, 2, 0xFFFF, 0, "Bruce", TextAlign.CENTER), MirrorCodec.decode(p))
        assertEquals(TextAlign.LEFT, (MirrorCodec.decode(packet(16, 0, 0, 1, 1, 1, tail = "a".toByteArray())) as MirrorOp.Text).align)
    }

    @Test
    fun `rechaza longitudes incoherentes y codigos desconocidos`() {
        assertNull(MirrorCodec.decode(packet(2, 1, 2, 3)))
        assertNull(MirrorCodec.decode(packet(50, 1)))
        val p = packet(0, 1).also { it[1] = 9 }
        assertNull(MirrorCodec.decode(p))
    }

    @Test
    fun `secuencia del volcado`() {
        val bytes = info(240, 135, 1) + packet(0, 0) + packet(2, 0, 0, 10, 10, 0xF800)
        assertEquals(3, MirrorCodec.decodeAll(bytes).size)
    }

    @Test
    fun `color RGB565`() {
        assertEquals(0xFFFF0000.toInt(), rgb565ToArgb(0xF800))
        assertEquals(0xFF00FF00.toInt(), rgb565ToArgb(0x07E0))
        assertEquals(0xFFFFFFFF.toInt(), rgb565ToArgb(0xFFFF))
        assertEquals(0xFF000000.toInt(), rgb565ToArgb(0))
    }
}

class MirrorDemuxTest {
    @Test
    fun `separa texto y paquetes intercalados aunque lleguen partidos`() {
        val d = MirrorDemux()
        val all = "Display: Started\n".toByteArray() + info(240, 135, 1) + packet(0, 0x1234) + "ok\n".toByteArray()
        val first = d.feed(all.copyOfRange(0, 20))
        val second = d.feed(all.copyOfRange(20, all.size))
        assertEquals("Display: Started\nok\n", String(first.text + second.text))
        assertEquals(listOf(MirrorOp.Info(ScreenInfo(240, 135, 1)), MirrorOp.FillScreen(0x1234)), first.ops + second.ops)
    }

    @Test
    fun `un 0xAA sin paquete coherente es texto`() {
        val d = MirrorDemux()
        val utf8 = "ª".toByteArray()
        val out = d.feed(utf8 + "bc\n".toByteArray())
        assertEquals("ªbc\n", String(out.text, Charsets.UTF_8))
        assertTrue(out.ops.isEmpty())
    }
}

class MirrorDumpCollectorTest {
    private fun hex(bytes: ByteArray) = bytes.joinToString(" ") { "%02X".format(it) }

    @Test
    fun `recoge el volcado hexadecimal`() {
        val c = MirrorDumpCollector()
        val bytes = info(240, 135, 1) + packet(0, 0)
        assertEquals(MirrorDumpCollector.Result.NotDump, c.line("hola"))
        assertEquals(MirrorDumpCollector.Result.Consumed, c.line("Binary Dump:"))
        assertEquals(MirrorDumpCollector.Result.Consumed, c.line(hex(bytes.copyOfRange(0, 8)) + " "))
        assertEquals(MirrorDumpCollector.Result.Consumed, c.line(hex(bytes.copyOfRange(8, bytes.size))))
        val done = c.line("[End of Dump]") as MirrorDumpCollector.Result.Complete
        assertEquals(listOf(MirrorOp.Info(ScreenInfo(240, 135, 1)), MirrorOp.FillScreen(0)), done.ops)
    }

    @Test
    fun `una linea ajena abandona el volcado`() {
        val c = MirrorDumpCollector()
        c.line("Binary Dump:")
        assertEquals(MirrorDumpCollector.Result.NotDump, c.line("Error: no memory"))
        assertEquals(false, c.collecting)
    }
}

class MirrorSceneTest {
    @Test
    fun `borrar pantalla descarta lo anterior y el limite quita lo mas antiguo`() {
        val s = MirrorScene(maxOps = 2)
        s.apply(MirrorOp.Info(ScreenInfo(240, 135, 1)))
        s.apply(MirrorOp.Pixel(1, 1, 1))
        s.apply(MirrorOp.FillScreen(0))
        assertEquals(listOf(MirrorOp.FillScreen(0)), s.ops)
        s.apply(MirrorOp.Pixel(2, 2, 2))
        s.apply(MirrorOp.Pixel(3, 3, 3))
        assertEquals(listOf(MirrorOp.Pixel(2, 2, 2), MirrorOp.Pixel(3, 3, 3)), s.ops)
        assertEquals(ScreenInfo(240, 135, 1), s.info)
    }

    @Test
    fun `comandos de navegacion`() {
        assertEquals("nav up", MirrorCommands.nav(NavKey.UP))
        assertEquals("nav sel 500", MirrorCommands.nav(NavKey.SELECT, MirrorCommands.LONG_PRESS_MS))
    }
}
