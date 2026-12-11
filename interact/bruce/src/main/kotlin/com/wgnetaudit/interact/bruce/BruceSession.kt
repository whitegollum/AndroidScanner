// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * Historial de lo enviado en la sesión, para recorrerlo con ↑/↓ (SPEC-002 §6.3). Solo vive en memoria:
 * puede contener rutas o valores que el usuario no quiere guardar.
 */
class InputHistory(private val max: Int = MAX) {
    private val items = ArrayDeque<String>()
    /** Posición al recorrer: `items.size` significa "línea nueva". */
    private var cursor = 0

    val entries: List<String> get() = items.toList()

    fun add(line: String) {
        val clean = line.trim()
        if (clean.isEmpty()) return
        items.remove(clean)
        items.addLast(clean)
        while (items.size > max) items.removeFirst()
        cursor = items.size
    }

    /** Anterior (más antiguo); nulo si no hay nada. */
    fun previous(): String? {
        if (items.isEmpty()) return null
        cursor = (cursor - 1).coerceAtLeast(0)
        return items[cursor]
    }

    /** Siguiente (más reciente); cadena vacía al pasar del último. */
    fun next(): String? {
        if (items.isEmpty()) return null
        cursor = (cursor + 1).coerceAtMost(items.size)
        return items.getOrElse(cursor) { "" }
    }

    companion object {
        const val MAX = 50
    }
}

/** Datos de la cabecera del registro exportado. */
data class SessionInfo(
    val deviceLabel: String,
    val vidPid: String,
    val baudRate: Int,
    val lineEnding: LineEnding,
    val catalogVersion: String,
    val exportedAt: Instant = Instant.now(),
    val zone: ZoneId = ZoneId.systemDefault(),
)

/** Registro de sesión en texto plano (SPEC-002 §6.6). */
object SessionExport {
    private val stamp: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss XXX")
    private val fileStamp: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")

    fun render(info: SessionInfo?, output: String, appVersion: String): String = buildString {
        appendLine("# WGnetAudit $appVersion - Bruce serial session")
        info?.let {
            appendLine("# Exported: ${stamp.format(it.exportedAt.atZone(it.zone))}")
            appendLine("# Device: ${it.deviceLabel} (${it.vidPid})")
            appendLine("# Serial: ${it.baudRate} 8N1, line ending ${it.lineEnding.name}")
            appendLine("# Command catalog: ${it.catalogVersion}")
        }
        appendLine("#")
        append(output)
        if (output.isNotEmpty() && !output.endsWith("\n")) appendLine()
    }

    fun fileName(at: Instant = Instant.now(), zone: ZoneId = ZoneId.systemDefault()): String =
        "bruce-session-${fileStamp.format(at.atZone(zone))}.txt"
}

/** Búsqueda en la salida (SPEC-002 §6.3): líneas que contienen [query], sin distinguir mayúsculas. */
fun matchingLines(output: String, query: String): List<String> {
    val q = query.trim()
    if (q.isEmpty()) return emptyList()
    return output.lineSequence().filter { it.contains(q, ignoreCase = true) }.toList()
}
