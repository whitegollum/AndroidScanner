// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

/** Línea recibida del dispositivo. [echo]: es la repetición de un comando que acaba de enviar la app. */
data class BruceLine(val text: String, val echo: Boolean = false)

/**
 * Trocea en líneas el texto que llega del dispositivo (SPEC-002 §5). Recibe texto ya decodificado y sin
 * secuencias ANSI; acepta `\n`, `\r\n` y `\r` sueltos como fin de línea y aplica los retrocesos.
 * Lo que queda sin fin de línea (un prompt, una respuesta a medias) se expone en [pending].
 */
class BruceLineSplitter {
    private val current = StringBuilder()
    private var lastWasCr = false
    private val sent = ArrayDeque<String>()

    /** Texto recibido que aún no forma una línea completa. */
    val pending: String get() = current.toString()

    /**
     * Anota una línea enviada: si el dispositivo la repite, la próxima línea igual se marca como eco.
     * Se recuerdan las últimas [MAX_SENT].
     */
    fun sent(line: String) {
        if (line.isBlank()) return
        sent.addLast(line.trim())
        while (sent.size > MAX_SENT) sent.removeFirst()
    }

    fun feed(text: String): List<BruceLine> {
        val out = mutableListOf<BruceLine>()
        for (c in text) {
            when (c) {
                '\n' -> if (lastWasCr) lastWasCr = false else out += finish()
                '\r' -> { out += finish(); lastWasCr = true; continue }
                '\b' -> if (current.isNotEmpty()) current.setLength(current.length - 1)
                else -> current.append(c)
            }
            lastWasCr = false
        }
        return out
    }

    private fun finish(): BruceLine {
        val text = current.toString()
        current.setLength(0)
        return BruceLine(text, echo = consumeEcho(text))
    }

    /** Eco directo (`help`) o tras un prompt (`# help`, `bruce> help`). */
    private fun consumeEcho(text: String): Boolean {
        val t = text.trim()
        if (t.isEmpty()) return false
        val match = sent.firstOrNull { t == it || t.endsWith(" $it") || t.endsWith(">$it") || t.endsWith("#$it") }
            ?: return false
        sent.remove(match)
        return true
    }

    companion object {
        const val MAX_SENT = 8
    }
}

/** Convierte trozos de texto en líneas completas; al terminar emite lo pendiente, si lo hay. */
fun Flow<String>.bruceLines(splitter: BruceLineSplitter = BruceLineSplitter()): Flow<BruceLine> = flow {
    collect { chunk -> splitter.feed(chunk).forEach { emit(it) } }
    splitter.pending.takeIf { it.isNotEmpty() }?.let { emit(BruceLine(it)) }
}
