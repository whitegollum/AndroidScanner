// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Instant
import java.time.ZoneOffset

class CrashDetectorTest {
    @Test
    fun `reconoce los mensajes de fallo y arranque del ESP32`() {
        val cases = mapOf(
            "Guru Meditation Error: Core  1 panic'ed (LoadProhibited). Exception was unhandled." to FindingKind.PANIC,
            "Backtrace: 0x40081234:0x3ffb1230 0x400d5678:0x3ffb1250" to FindingKind.BACKTRACE,
            "Debug exception reason: Stack canary watchpoint triggered (loopTask)" to FindingKind.STACK_OVERFLOW,
            "E (12345) task_wdt: Task watchdog got triggered." to FindingKind.WATCHDOG,
            "CORRUPT HEAP: Bad head at 0x3ffb1234" to FindingKind.HEAP,
            "abort() was called at PC 0x40082d3a on core 1" to FindingKind.ABORT,
            "Brownout detector was triggered" to FindingKind.BROWNOUT,
            "rst:0xc (RTC_SW_CPU_RST),boot:0x8 (SPI_FAST_FLASH_BOOT)" to FindingKind.RESET_REASON,
            "Rebooting..." to FindingKind.REBOOTING,
        )
        cases.forEach { (line, kind) -> assertEquals(kind, CrashDetector.scan(line, 1)?.kind, line) }
        assertNull(CrashDetector.scan("Display: Started async serial", 1))
    }
}

class SerialTraceTest {
    @Test
    fun `anillo limitado por entradas y por bytes`() {
        val t = SerialTrace(maxEntries = 3, maxBytes = 10)
        repeat(4) { t.add(TraceEntry(it.toLong(), TraceDirection.RX, ByteArray(2))) }
        assertEquals(3, t.size)
        assertEquals(1, t.dropped)
        t.add(TraceEntry(9, TraceDirection.TX, ByteArray(8)))
        assertTrue(t.entries.sumOf { it.bytes.size } <= 10)
        t.clear()
        assertEquals(0, t.size)
    }
}

class TraceExportTest {
    @Test
    fun `fichero con resumen, sucesos y volcado hexadecimal`() {
        val trace = SerialTrace()
        val base = Instant.parse("2026-11-21T10:00:00Z").toEpochMilli()
        trace.add(TraceEntry(base, TraceDirection.EVENT, note = "connected"))
        trace.add(TraceEntry(base + 5, TraceDirection.TX, "display start\n".toByteArray()))
        trace.add(TraceEntry(base + 12, TraceDirection.RX, byteArrayOf(0xAA.toByte(), 5, 0, 0, 0x1F)))
        val text = TraceExport.render(
            info = null,
            appVersion = "1.10.0",
            stats = MirrorStats(packets = 1, dumpsRequested = 2, dumpsCompleted = 1, dumpsAborted = 1, disconnects = 1, lastDisconnectMs = base + 20),
            findings = listOf(DiagnosticFinding(base + 15, FindingKind.PANIC, "Guru Meditation Error")),
            trace = trace,
            settingsSummary = "baud=115200",
            zone = ZoneOffset.UTC,
            now = Instant.parse("2026-11-21T10:01:00Z"),
        )
        assertTrue("dumps requested/completed/aborted: 2/1/1" in text)
        assertTrue("disconnects: 1 (last 10:00:00.020)" in text)
        assertTrue("10:00:00.015  PANIC  Guru Meditation Error" in text)
        assertTrue("10:00:00.000  --  connected" in text)
        assertTrue("10:00:00.005  TX  64 69 73 70 6C 61 79 20 73 74 61 72 74 0A" in text)
        assertTrue("| display start." in text)
        assertTrue("10:00:00.012  RX  AA 05 00 00 1F" in text)
    }

    @Test
    fun `nombre de fichero`() =
        assertEquals("bruce-diagnostics-20261121-100000.txt", TraceExport.fileName(Instant.parse("2026-11-21T10:00:00Z"), ZoneOffset.UTC))

    @Test
    fun `retardo fuera de las opciones vuelve a cero`() =
        assertEquals(0, BruceSettings.decode("""{"mirrorStartDelayMs":1234}""").mirrorStartDelayMs)
}
