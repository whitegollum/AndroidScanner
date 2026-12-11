// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/*
 * Diagnóstico de la conexión serie (SPEC-002 MB-3): registro completo con marcas de tiempo, detección de
 * pánicos y reinicios del ESP32 en el texto recibido, y contadores de la réplica.
 */

enum class TraceDirection { RX, TX, EVENT }

/** Entrada del registro: bytes en bruto (RX/TX) o un suceso de la app (EVENT, en [note]). */
class TraceEntry(val timeMs: Long, val direction: TraceDirection, val bytes: ByteArray = ByteArray(0), val note: String? = null)

/**
 * Registro en anillo de todo lo enviado y recibido. Conserva como mucho [maxEntries] entradas y [maxBytes]
 * bytes; descarta lo más antiguo y lo cuenta en [dropped].
 */
class SerialTrace(private val maxEntries: Int = MAX_ENTRIES, private val maxBytes: Int = MAX_BYTES) {
    private val items = ArrayDeque<TraceEntry>()
    private var bytes = 0

    var dropped = 0
        private set

    val size: Int get() = items.size

    val entries: List<TraceEntry> get() = items.toList()

    fun add(entry: TraceEntry) {
        items.addLast(entry)
        bytes += entry.bytes.size
        while (items.size > maxEntries || (bytes > maxBytes && items.size > 1)) {
            bytes -= items.removeFirst().bytes.size
            dropped++
        }
    }

    fun clear() {
        items.clear()
        bytes = 0
        dropped = 0
    }

    companion object {
        const val MAX_ENTRIES = 50_000
        const val MAX_BYTES = 4 * 1024 * 1024
    }
}

/** Lo que se sabe del fallo a partir del texto que envía el ESP32. */
enum class FindingKind { PANIC, BACKTRACE, WATCHDOG, STACK_OVERFLOW, HEAP, ABORT, BROWNOUT, RESET_REASON, REBOOTING }

data class DiagnosticFinding(val timeMs: Long, val kind: FindingKind, val line: String)

/**
 * Reconoce en las líneas recibidas los mensajes estándar del ESP32 cuando falla o arranca: pánico, traza de
 * pila, perro guardián, desbordamiento de pila, montículo corrupto, abort, caída de tensión y motivo de reinicio.
 */
object CrashDetector {
    private val rules: List<Pair<FindingKind, Regex>> = listOf(
        FindingKind.PANIC to Regex("Guru Meditation Error", RegexOption.IGNORE_CASE),
        FindingKind.BACKTRACE to Regex("^\\s*Backtrace:", RegexOption.IGNORE_CASE),
        FindingKind.STACK_OVERFLOW to Regex("Stack canary watchpoint|stack overflow", RegexOption.IGNORE_CASE),
        FindingKind.WATCHDOG to Regex("watchdog got triggered|Task watchdog|Interrupt wdt|TG\\d+WDT", RegexOption.IGNORE_CASE),
        FindingKind.HEAP to Regex("CORRUPT HEAP|heap_caps|multi_heap", RegexOption.IGNORE_CASE),
        FindingKind.ABORT to Regex("abort\\(\\) was called|assert failed|assertion .* failed", RegexOption.IGNORE_CASE),
        FindingKind.BROWNOUT to Regex("Brownout detector", RegexOption.IGNORE_CASE),
        FindingKind.RESET_REASON to Regex("^\\s*rst:0x[0-9a-f]+", RegexOption.IGNORE_CASE),
        FindingKind.REBOOTING to Regex("^\\s*Rebooting\\.\\.\\.", RegexOption.IGNORE_CASE),
    )

    fun scan(line: String, timeMs: Long): DiagnosticFinding? {
        val kind = rules.firstOrNull { (_, regex) -> regex.containsMatchIn(line) }?.first ?: return null
        return DiagnosticFinding(timeMs, kind, line.trim().take(MAX_LINE))
    }

    private const val MAX_LINE = 300
}

/** Contadores de la réplica y de la conexión. */
data class MirrorStats(
    val packets: Long = 0,
    /** Bytes 0xAA que no abrían un paquete coherente (posible pérdida de sincronía o texto). */
    val rejectedHeaders: Long = 0,
    val textBytes: Long = 0,
    val dumpsRequested: Int = 0,
    val dumpsCompleted: Int = 0,
    val dumpsAborted: Int = 0,
    val disconnects: Int = 0,
    val connectedAtMs: Long? = null,
    val lastDisconnectMs: Long? = null,
)

/** Fichero de diagnóstico: resumen, sucesos detectados y el registro completo en hexadecimal y texto. */
object TraceExport {
    private val time: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss.SSS")
    private val stamp: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss XXX")
    private val fileStamp: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")
    private const val PER_LINE = 16

    fun render(
        info: SessionInfo?,
        appVersion: String,
        stats: MirrorStats,
        findings: List<DiagnosticFinding>,
        trace: SerialTrace,
        settingsSummary: String,
        zone: ZoneId = ZoneId.systemDefault(),
        now: Instant = Instant.now(),
    ): String = buildString {
        fun t(ms: Long) = time.format(Instant.ofEpochMilli(ms).atZone(zone))
        appendLine("# WGnetAudit $appVersion - Bruce serial diagnostics")
        appendLine("# Exported: ${stamp.format(now.atZone(zone))}")
        info?.let {
            appendLine("# Device: ${it.deviceLabel} (${it.vidPid})")
            appendLine("# Serial: ${it.baudRate} 8N1, line ending ${it.lineEnding.name}")
        }
        appendLine("# Settings: $settingsSummary")
        appendLine("#")
        appendLine("## Summary")
        appendLine("mirror packets: ${stats.packets}")
        appendLine("rejected 0xAA headers: ${stats.rejectedHeaders}")
        appendLine("text bytes: ${stats.textBytes}")
        appendLine("dumps requested/completed/aborted: ${stats.dumpsRequested}/${stats.dumpsCompleted}/${stats.dumpsAborted}")
        appendLine("disconnects: ${stats.disconnects}" + (stats.lastDisconnectMs?.let { " (last ${t(it)})" } ?: ""))
        appendLine("trace entries: ${trace.size}, dropped (oldest): ${trace.dropped}")
        appendLine()
        appendLine("## Findings")
        if (findings.isEmpty()) appendLine("(none)")
        findings.forEach { appendLine("${t(it.timeMs)}  ${it.kind.name}  ${it.line}") }
        appendLine()
        appendLine("## Trace (time, direction, hex | text)")
        trace.entries.forEach { e ->
            when (e.direction) {
                TraceDirection.EVENT -> appendLine("${t(e.timeMs)}  --  ${e.note.orEmpty()}")
                else -> e.bytes.asList().chunked(PER_LINE).forEachIndexed { i, chunk ->
                    val prefix = if (i == 0) "${t(e.timeMs)}  ${e.direction.name}" else " ".repeat(16)
                    val hex = chunk.joinToString(" ") { "%02X".format(it) }.padEnd(PER_LINE * 3 - 1)
                    val text = chunk.joinToString("") { b -> val c = b.toInt() and 0xFF; if (c in 0x20..0x7E) c.toChar().toString() else "." }
                    appendLine("$prefix  $hex | $text")
                }
            }
        }
    }

    fun fileName(at: Instant = Instant.now(), zone: ZoneId = ZoneId.systemDefault()): String =
        "bruce-diagnostics-${fileStamp.format(at.atZone(zone))}.txt"
}
