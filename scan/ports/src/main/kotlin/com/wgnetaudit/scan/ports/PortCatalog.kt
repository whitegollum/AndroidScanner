// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.ports

/** Conjunto de puertos TCP a escanear (SPEC-001 FR-PORT-02). */
enum class PortSelection {
    /** Lista curada de ~100 puertos domésticos. */
    QUICK,

    /** Puertos bien conocidos 1–1024 más la lista curada (~1100). */
    STANDARD,

    /** 1–65535 (solo modo experto). */
    FULL,
}

/**
 * Catálogo de puertos: listas de escaneo y nombre habitual del servicio de cada puerto.
 * Los datos viven en un fichero versionado de recursos (NFR-11), no en el código.
 */
object PortCatalog {
    private const val RESOURCE = "top-home.v1.txt"
    private const val WELL_KNOWN_MAX = 1024
    private const val MAX_PORT = 65535

    private val curated: List<Pair<Int, String>> by lazy { load() }

    private val names: Map<Int, String> by lazy { curated.toMap() }

    /** Lista curada en orden de prioridad. */
    val quick: List<Int> by lazy { curated.map { it.first } }

    /** La curada primero (prioridad) y después el resto de 1–1024 en orden. */
    val standard: List<Int> by lazy { (quick + (1..WELL_KNOWN_MAX)).distinct() }

    fun ports(selection: PortSelection): List<Int> = when (selection) {
        PortSelection.QUICK -> quick
        PortSelection.STANDARD -> standard
        PortSelection.FULL -> (standard + (1..MAX_PORT)).distinct()
    }

    /** Nombre habitual del servicio TCP en ese puerto, si está en el catálogo. */
    fun serviceName(port: Int): String? = names[port]

    /** Parsea una lista personalizada como `22,80,443,8000-8100`; nulo si no es válida. */
    fun parseCustom(text: String): List<Int>? {
        val result = LinkedHashSet<Int>()
        for (raw in text.split(',')) {
            val part = raw.trim()
            if (part.isEmpty()) continue
            val dash = part.indexOf('-')
            if (dash < 0) {
                result += part.toIntOrNull()?.takeIf { it in 1..MAX_PORT } ?: return null
            } else {
                val from = part.substring(0, dash).trim().toIntOrNull() ?: return null
                val to = part.substring(dash + 1).trim().toIntOrNull() ?: return null
                if (from !in 1..MAX_PORT || to !in from..MAX_PORT) return null
                result += from..to
            }
        }
        return result.toList().ifEmpty { null }
    }

    internal fun parse(lines: Sequence<String>): List<Pair<Int, String>> = lines
        .map { it.substringBefore('#').trim() }
        .filter { it.isNotEmpty() }
        .map { line ->
            val parts = line.split(Regex("\\s+"))
            val port = parts[0].toInt()
            require(port in 1..MAX_PORT) { "Puerto fuera de rango en el catálogo: $port" }
            port to parts.getOrElse(1) { "" }
        }
        .toList()

    private fun load(): List<Pair<Int, String>> {
        val stream = PortCatalog::class.java.getResourceAsStream(RESOURCE)
            ?: error("No se encuentra el catálogo de puertos $RESOURCE")
        return stream.bufferedReader().useLines { parse(it) }
    }
}
