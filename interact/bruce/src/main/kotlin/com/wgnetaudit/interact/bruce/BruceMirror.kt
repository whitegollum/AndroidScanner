// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

/*
 * Réplica de la pantalla de Bruce por serie (SPEC-002 MB-3). Implementación propia a partir del formato de
 * paquetes documentado como interfaz (D-B01): cabecera 0xAA, longitud total en un byte, código de operación y
 * parámetros enteros de 16 bits big-endian; colores RGB565.
 */

/** Tamaño de la pantalla del dispositivo, enviado al empezar la réplica y al principio de cada volcado. */
data class ScreenInfo(val width: Int, val height: Int, val rotation: Int)

enum class TextAlign { LEFT, CENTER, RIGHT }

/** Operación de dibujo de la pantalla del dispositivo. Coordenadas en píxeles del dispositivo; colores RGB565. */
sealed interface MirrorOp {
    data class Info(val info: ScreenInfo) : MirrorOp
    data class FillScreen(val color: Int) : MirrorOp
    data class Rect(val x: Int, val y: Int, val w: Int, val h: Int, val color: Int, val fill: Boolean) : MirrorOp
    data class RoundRect(val x: Int, val y: Int, val w: Int, val h: Int, val r: Int, val color: Int, val fill: Boolean) : MirrorOp
    data class Circle(val x: Int, val y: Int, val r: Int, val color: Int, val fill: Boolean) : MirrorOp
    data class Ellipse(val x: Int, val y: Int, val rx: Int, val ry: Int, val color: Int, val fill: Boolean) : MirrorOp
    data class Triangle(val x1: Int, val y1: Int, val x2: Int, val y2: Int, val x3: Int, val y3: Int, val color: Int, val fill: Boolean) : MirrorOp
    data class Line(val x0: Int, val y0: Int, val x1: Int, val y1: Int, val color: Int) : MirrorOp
    data class FastLine(val x: Int, val y: Int, val length: Int, val color: Int, val vertical: Boolean) : MirrorOp
    data class WideLine(val ax: Int, val ay: Int, val bx: Int, val by: Int, val width: Int, val color: Int) : MirrorOp

    /** Ángulos en grados con 0 hacia abajo (las 6) y sentido horario, como los da el dispositivo. */
    data class Arc(val x: Int, val y: Int, val r: Int, val innerR: Int, val start: Int, val end: Int, val color: Int) : MirrorOp
    data class Pixel(val x: Int, val y: Int, val color: Int) : MirrorOp

    /** [size]: tamaño de texto del dispositivo (1 = 8 px de alto). Sin fondo si [bg] es igual a [fg]. */
    data class Text(val x: Int, val y: Int, val size: Int, val fg: Int, val bg: Int, val text: String, val align: TextAlign) : MirrorOp

    /** Imagen guardada en el dispositivo: la app no puede leerla; solo se marca su posición. */
    data class Image(val x: Int, val y: Int, val path: String) : MirrorOp
}

/** Decodificación de paquetes de la réplica. */
object MirrorCodec {
    const val HEADER = 0xAA
    const val MAX_PACKET = 128
    private const val TEXT_HEADER = 13
    private const val IMAGE_HEADER = 12

    /** Longitud válida de un paquete con código [op]: exacta en los fijos, mínima en texto e imagen. */
    fun isValidLength(op: Int, length: Int): Boolean {
        if (length > MAX_PACKET) return false
        return when (op) {
            in 14..17 -> length >= TEXT_HEADER
            18 -> length >= IMAGE_HEADER
            else -> FIXED[op] == length
        }
    }

    /** Decodifica un paquete completo (cabecera incluida); nulo si no es válido. */
    fun decode(p: ByteArray): MirrorOp? {
        if (p.size < 3 || p.u8(0) != HEADER || p.u8(1) != p.size) return null
        val op = p.u8(2)
        if (!isValidLength(op, p.size)) return null
        fun s(i: Int) = p.s16(3 + 2 * i)
        fun c(i: Int) = p.u16(3 + 2 * i)
        return when (op) {
            0 -> MirrorOp.FillScreen(c(0))
            1, 2 -> MirrorOp.Rect(s(0), s(1), s(2), s(3), c(4), fill = op == 2)
            3, 4 -> MirrorOp.RoundRect(s(0), s(1), s(2), s(3), s(4), c(5), fill = op == 4)
            5, 6 -> MirrorOp.Circle(s(0), s(1), s(2), c(3), fill = op == 6)
            7, 8 -> MirrorOp.Triangle(s(0), s(1), s(2), s(3), s(4), s(5), c(6), fill = op == 8)
            9, 10 -> MirrorOp.Ellipse(s(0), s(1), s(2), s(3), c(4), fill = op == 10)
            11 -> MirrorOp.Line(s(0), s(1), s(2), s(3), c(4))
            12 -> MirrorOp.Arc(s(0), s(1), s(2), s(3), s(4), s(5), c(6))
            13 -> MirrorOp.WideLine(s(0), s(1), s(2), s(3), s(4), c(5))
            in 14..17 -> MirrorOp.Text(
                s(0), s(1), c(2), c(3), c(4),
                String(p, TEXT_HEADER, p.size - TEXT_HEADER, Charsets.UTF_8),
                when (op) {
                    14 -> TextAlign.CENTER
                    15 -> TextAlign.RIGHT
                    else -> TextAlign.LEFT
                },
            )
            18 -> MirrorOp.Image(s(0), s(1), String(p, IMAGE_HEADER, p.size - IMAGE_HEADER, Charsets.UTF_8))
            19 -> MirrorOp.Pixel(s(1), s(2), c(0))
            20, 21 -> MirrorOp.FastLine(s(0), s(1), s(2), c(3), vertical = op == 20)
            99 -> MirrorOp.Info(ScreenInfo(c(0), c(1), p.u8(7)))
            else -> null
        }
    }

    /** Paquetes seguidos (el volcado): se leen por longitud; un byte inesperado corta la lectura. */
    fun decodeAll(bytes: ByteArray): List<MirrorOp> {
        val out = mutableListOf<MirrorOp>()
        var i = 0
        while (i + 3 <= bytes.size) {
            val len = bytes.u8(i + 1)
            if (bytes.u8(i) != HEADER || len < 3 || i + len > bytes.size) break
            decode(bytes.copyOfRange(i, i + len))?.let { out += it }
            i += len
        }
        return out
    }

    /** Longitudes de los paquetes de tamaño fijo, por código de operación. */
    private val FIXED = mapOf(
        0 to 5, 1 to 13, 2 to 13, 3 to 15, 4 to 15, 5 to 11, 6 to 11, 7 to 17, 8 to 17, 9 to 13, 10 to 13,
        11 to 13, 12 to 19, 13 to 17, 19 to 9, 20 to 11, 21 to 11, 99 to 8,
    )

    internal fun ByteArray.u8(i: Int) = this[i].toInt() and 0xFF
    private fun ByteArray.u16(i: Int) = (u8(i) shl 8) or u8(i + 1)
    private fun ByteArray.s16(i: Int) = u16(i).toShort().toInt()
}

/** Bytes recibidos ya separados: el texto de la CLI y las operaciones de la réplica. */
class Demuxed(val text: ByteArray, val ops: List<MirrorOp>)

/**
 * Separa en el mismo puerto el texto de la CLI y los paquetes binarios de la réplica. Un 0xAA solo abre paquete
 * si la longitud y el código que le siguen son coherentes; si no, es texto. Un paquete a medias espera al
 * siguiente trozo.
 */
class MirrorDemux {
    private var pending = ByteArray(0)

    /** 0xAA que no abrían un paquete coherente y se trataron como texto (diagnóstico). */
    var rejectedHeaders = 0L
        private set

    fun feed(bytes: ByteArray): Demuxed {
        val data = if (pending.isEmpty()) bytes else pending + bytes
        pending = ByteArray(0)
        val text = java.io.ByteArrayOutputStream(data.size)
        val ops = mutableListOf<MirrorOp>()
        var i = 0
        while (i < data.size) {
            val b = data[i].toInt() and 0xFF
            if (b != MirrorCodec.HEADER) {
                text.write(b)
                i++
                continue
            }
            if (data.size - i < 3) {
                pending = data.copyOfRange(i, data.size)
                break
            }
            val len = data[i + 1].toInt() and 0xFF
            val op = data[i + 2].toInt() and 0xFF
            if (!MirrorCodec.isValidLength(op, len)) {
                rejectedHeaders++
                text.write(b)
                i++
                continue
            }
            if (data.size - i < len) {
                pending = data.copyOfRange(i, data.size)
                break
            }
            val op2 = MirrorCodec.decode(data.copyOfRange(i, i + len))
            if (op2 == null) {
                rejectedHeaders++
                text.write(b)
                i++
            } else {
                ops += op2
                i += len
            }
        }
        return Demuxed(text.toByteArray(), ops)
    }
}

/**
 * Recoge el volcado de `display dump`, que llega como texto: una línea de apertura, líneas de bytes en
 * hexadecimal y una de cierre.
 */
class MirrorDumpCollector {
    sealed interface Result {
        /** La línea no pertenece a un volcado. */
        data object NotDump : Result

        /** Parte del volcado; aún no ha terminado. */
        data object Consumed : Result

        data class Complete(val ops: List<MirrorOp>) : Result
    }

    private var bytes: java.io.ByteArrayOutputStream? = null

    val collecting: Boolean get() = bytes != null

    fun line(text: String): Result {
        val t = text.trim()
        val current = bytes
        if (current == null) {
            if (t.equals(START, ignoreCase = true)) {
                bytes = java.io.ByteArrayOutputStream()
                return Result.Consumed
            }
            return Result.NotDump
        }
        if (t.equals(END, ignoreCase = true)) {
            bytes = null
            return Result.Complete(MirrorCodec.decodeAll(current.toByteArray()))
        }
        val parsed = t.split(' ').filter { it.isNotEmpty() }.map { it.toIntOrNull(HEX) }
        if (parsed.isEmpty() || parsed.any { it == null || it > MAX_BYTE }) {
            // Línea ajena en mitad del volcado: se abandona para no quedarse tragando la salida.
            bytes = null
            return Result.NotDump
        }
        parsed.forEach { current.write(it!!) }
        return Result.Consumed
    }

    private companion object {
        const val START = "Binary Dump:"
        const val END = "[End of Dump]"
        const val HEX = 16
        const val MAX_BYTE = 0xFF
    }
}

/**
 * Lo que hay que dibujar: las operaciones desde el último borrado de pantalla. Si se pasan de [maxOps] se
 * descartan las más antiguas (puede dejar restos hasta el siguiente borrado o volcado).
 */
class MirrorScene(private val maxOps: Int = MAX_OPS) {
    var info: ScreenInfo? = null
        private set
    private val list = ArrayDeque<MirrorOp>()

    val ops: List<MirrorOp> get() = list.toList()

    fun apply(op: MirrorOp) {
        when (op) {
            is MirrorOp.Info -> info = op.info
            is MirrorOp.FillScreen -> {
                list.clear()
                list.addLast(op)
            }
            else -> {
                list.addLast(op)
                while (list.size > maxOps) list.removeFirst()
            }
        }
    }

    /** Un volcado sustituye todo lo anterior. */
    fun reset(snapshot: List<MirrorOp>) {
        list.clear()
        snapshot.forEach(::apply)
    }

    fun clear() {
        list.clear()
        info = null
    }

    companion object {
        const val MAX_OPS = 4_000
    }
}

/** Botones del dispositivo que se pulsan desde la réplica. */
enum class NavKey(val word: String) {
    UP("up"), DOWN("down"), PREV("prev"), NEXT("next"), SELECT("sel"), ESC("esc"), NEXT_PAGE("nextpage"), PREV_PAGE("prevpage")
}

/** Comandos de la CLI que usa la réplica. */
object MirrorCommands {
    const val START = "display start"
    const val STOP = "display stop"
    const val DUMP = "display dump"

    /** Pulsación larga de Selección: abre el menú. */
    const val LONG_PRESS_MS = 500

    fun nav(key: NavKey, durationMs: Int? = null): String = if (durationMs == null) "nav ${key.word}" else "nav ${key.word} $durationMs"
}

/** RGB565 a ARGB opaco de 32 bits. */
fun rgb565ToArgb(c: Int): Int {
    val r = (c shr 11) and 0x1F
    val g = (c shr 5) and 0x3F
    val b = c and 0x1F
    return (0xFF shl 24) or ((r * 255 / 31) shl 16) or ((g * 255 / 63) shl 8) or (b * 255 / 31)
}
