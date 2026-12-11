// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.shell

import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction

/** Sesión de terminal de línea, común a Telnet y SSH (FR-INT-17). */
interface ShellSession : Closeable {
    /** Bloquea hasta recibir algo; devuelve el texto ya limpio, o nulo si la conexión se cerró. */
    fun read(): String?

    /** Envía una línea con su fin de línea. */
    fun send(line: String)

    /** Envía una tecla de control (Ctrl+C = 3, Tab = 9, Esc = 27…). */
    fun sendControl(code: Int)

    /** El servidor no repite lo que se escribe: la app debe mostrar en la salida la línea enviada. */
    val localEcho: Boolean
}

/** Teclas de la fila de control (FR-INT-17). */
object ControlKeys {
    const val CTRL_C = 3
    const val CTRL_D = 4
    const val TAB = 9
    const val ESC = 27
}

/**
 * Quita las secuencias ANSI (colores, movimiento del cursor, títulos) y los caracteres de control salvo
 * `\n`, `\t` y retroceso (FR-INT-17). Guarda estado: una secuencia puede llegar partida en dos lecturas.
 */
class AnsiStripper {
    private enum class State { TEXT, ESC, CSI, OSC, OSC_ESC }

    private var state = State.TEXT

    fun feed(text: String): String {
        val out = StringBuilder(text.length)
        for (c in text) {
            state = when (state) {
                State.TEXT -> when {
                    c == '\u001B' -> State.ESC
                    c == '\n' || c == '\t' || c == '\b' -> { out.append(c); State.TEXT }
                    c == '\r' || c.code < SPACE || c.code == DEL -> State.TEXT
                    else -> { out.append(c); State.TEXT }
                }
                State.ESC -> when (c) {
                    '[' -> State.CSI
                    ']' -> State.OSC
                    else -> State.TEXT // secuencia de dos caracteres (ESC 7, ESC =, ESC ( B…)
                }
                // Parámetros y finalizador de CSI: el finalizador está entre '@' y '~'.
                State.CSI -> if (c in '@'..'~') State.TEXT else State.CSI
                State.OSC -> when (c) {
                    '\u0007' -> State.TEXT
                    '\u001B' -> State.OSC_ESC
                    else -> State.OSC
                }
                State.OSC_ESC -> if (c == '\\') State.TEXT else State.OSC
            }
        }
        return out.toString()
    }

    private companion object {
        const val SPACE = 0x20
        const val DEL = 0x7F
    }
}

/** Decodifica UTF-8 por trozos sin romper los caracteres partidos entre dos lecturas. */
class Utf8Chunks {
    private val decoder = Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPLACE)
        .onUnmappableCharacter(CodingErrorAction.REPLACE)
    private var pending = ByteArray(0)

    fun decode(bytes: ByteArray, length: Int = bytes.size): String {
        val input = ByteBuffer.wrap(pending + bytes.copyOf(length))
        val out = CharBuffer.allocate(input.remaining() + 1)
        decoder.decode(input, out, false)
        pending = ByteArray(input.remaining()).also { input.get(it) }
        out.flip()
        return out.toString()
    }
}

/** Salida acumulada del terminal: aplica los retrocesos y conserva las últimas [maxLines] líneas. */
class TerminalBuffer(private val maxLines: Int = MAX_LINES) {
    private val text = StringBuilder()

    fun append(chunk: String): String {
        for (c in chunk) {
            if (c == '\b') {
                if (text.isNotEmpty() && text.last() != '\n') text.setLength(text.length - 1)
            } else {
                text.append(c)
            }
        }
        trim()
        return text.toString()
    }

    override fun toString(): String = text.toString()

    private fun trim() {
        var lines = text.count { it == '\n' }
        if (lines <= maxLines) return
        var cut = 0
        while (lines > maxLines) {
            cut = text.indexOf("\n", cut) + 1
            lines--
        }
        text.delete(0, cut)
    }

    companion object {
        const val MAX_LINES = 2_000
    }
}
