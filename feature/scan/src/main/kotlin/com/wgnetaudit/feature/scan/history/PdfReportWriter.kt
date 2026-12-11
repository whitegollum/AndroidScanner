// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan.history

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.text.Layout
import android.text.StaticLayout
import android.text.TextPaint
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.history.ScanSnapshot
import com.wgnetaudit.feature.scan.R
import com.wgnetaudit.feature.scan.findings.RULE_TEXTS
import java.io.OutputStream
import java.text.DateFormat
import java.util.Date

/**
 * Informe PDF (SPEC-001 FR-REP-02) con `android.graphics.pdf.PdfDocument`, sin dependencias:
 * resumen (nota y recuentos), hallazgos con su solución y lista de dispositivos.
 */
internal class PdfReportWriter(private val context: Context) {

    fun write(snapshot: ScanSnapshot, anonymized: Boolean, out: OutputStream) {
        val doc = PdfDocument()
        val w = Writer(doc)
        val date = DateFormat.getDateTimeInstance(DateFormat.LONG, DateFormat.SHORT).format(Date(snapshot.startedAtMillis))

        w.text(context.getString(R.string.pdf_title), SIZE_TITLE, bold = true)
        w.text(
            listOfNotNull(
                context.getString(R.string.pdf_network, snapshot.networkName ?: context.getString(R.string.pdf_network_hidden)),
                context.getString(R.string.pdf_date, date),
                context.getString(R.string.pdf_range, snapshot.target),
                context.getString(R.string.pdf_anonymized).takeIf { anonymized },
            ).joinToString("\n"),
            SIZE_SMALL,
            color = GREY,
        )
        w.space(12f)
        snapshot.grade?.let { grade ->
            w.text(context.getString(R.string.pdf_grade, grade.name, snapshot.score ?: 0), SIZE_H1, bold = true)
        }
        val open = snapshot.findings.filter { !it.accepted }
        w.text(
            FindingSeverity.entries.joinToString("   ") { sev -> "${severity(sev)}: ${open.count { it.severity == sev }}" },
            SIZE_BODY,
        )
        w.space(16f)

        w.text(context.getString(R.string.pdf_findings), SIZE_H1, bold = true)
        if (open.isEmpty()) w.text(context.getString(R.string.assess_clean), SIZE_BODY)
        open.forEach { finding(w, it, snapshot) }
        val accepted = snapshot.findings.filter { it.accepted }
        if (accepted.isNotEmpty()) {
            w.space(8f)
            w.text(context.getString(R.string.findings_accepted_section), SIZE_H2, bold = true)
            accepted.forEach { w.text("• ${title(it)} — ${affected(it, snapshot)}", SIZE_SMALL) }
        }

        w.space(16f)
        w.text(context.getString(R.string.pdf_devices, snapshot.hosts.size), SIZE_H1, bold = true)
        snapshot.hosts.forEach { h ->
            val head = listOfNotNull(h.displayName, h.ip.toString(), h.vendorModel, h.os).distinct().joinToString(" · ")
            w.text(head, SIZE_BODY, bold = true)
            val ports = h.openPorts.joinToString(", ") { p -> listOfNotNull(p.label, p.fingerprint?.productVersion).joinToString(" ") }
            if (ports.isNotEmpty()) w.text(ports, SIZE_SMALL, indent = 12f, color = GREY)
        }
        w.space(16f)
        w.text(context.getString(R.string.pdf_footer), SIZE_SMALL, color = GREY)
        w.finish()
        doc.writeTo(out)
        doc.close()
    }

    private fun finding(w: Writer, f: Finding, s: ScanSnapshot) {
        w.space(6f)
        w.text("[${severity(f.severity)}] ${title(f)}", SIZE_BODY, bold = true)
        w.text(affected(f, s), SIZE_SMALL, indent = 12f, color = GREY)
        RULE_TEXTS[f.ruleId]?.let { t ->
            w.text(context.getString(R.string.finding_fix) + ": " + context.getString(t.fix, *f.args.toTypedArray()), SIZE_SMALL, indent = 12f)
        }
        if (f.cves.isNotEmpty()) w.text(f.cves.take(MAX_CVES).joinToString(", "), SIZE_SMALL, indent = 12f, color = GREY)
    }

    private fun title(f: Finding) = RULE_TEXTS[f.ruleId]?.let { context.getString(it.title, *f.args.toTypedArray()) } ?: f.ruleId

    private fun affected(f: Finding, s: ScanSnapshot): String {
        val ip = f.hostIp ?: return context.getString(if (f.ruleId.startsWith("wifi_")) R.string.finding_scope_wifi else R.string.finding_scope_network)
        val host = s.hosts.firstOrNull { it.ip == ip }
        return listOfNotNull(host?.displayName, ip.toString(), f.port?.let { "$it/${f.protocol?.name?.lowercase() ?: "tcp"}" }).joinToString(" ")
    }

    private fun severity(s: FindingSeverity) = context.getString(
        when (s) {
            FindingSeverity.CRITICAL -> R.string.fsev_critical
            FindingSeverity.HIGH -> R.string.fsev_high
            FindingSeverity.MEDIUM -> R.string.fsev_medium
            FindingSeverity.LOW -> R.string.fsev_low
            FindingSeverity.INFO -> R.string.fsev_info
        },
    )

    /** Escribe texto con salto de línea y de página automáticos (A4, márgenes de 40 pt). */
    private class Writer(private val doc: PdfDocument) {
        private var pageNumber = 0
        private var page: PdfDocument.Page? = null
        private var y = 0f

        private fun ensurePage(height: Float) {
            if (page == null || y + height > PAGE_H - MARGIN) {
                page?.let(doc::finishPage)
                pageNumber++
                page = doc.startPage(PdfDocument.PageInfo.Builder(PAGE_W, PAGE_H, pageNumber).create())
                y = MARGIN
            }
        }

        fun text(text: String, size: Float, bold: Boolean = false, indent: Float = 0f, color: Int = Color.BLACK) {
            val paint = TextPaint(TextPaint.ANTI_ALIAS_FLAG).apply {
                textSize = size
                this.color = color
                typeface = if (bold) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            }
            val width = (PAGE_W - 2 * MARGIN - indent).toInt()
            val layout = StaticLayout.Builder.obtain(text, 0, text.length, paint, width).setAlignment(Layout.Alignment.ALIGN_NORMAL).build()
            // Un bloque más alto que la página se parte por líneas.
            var line = 0
            while (line < layout.lineCount) {
                ensurePage(layout.getLineBottom(line) - layout.getLineTop(line).toFloat())
                val canvas = page!!.canvas
                val start = layout.getLineStart(line)
                val end = layout.getLineEnd(line)
                canvas.drawText(text, start, end, MARGIN + indent, y - layout.getLineAscent(line), paint)
                y += (layout.getLineBottom(line) - layout.getLineTop(line)).toFloat()
                line++
            }
            y += 2f
        }

        fun space(points: Float) {
            y += points
        }

        fun finish() {
            ensurePage(0f)
            page?.let(doc::finishPage)
            page = null
        }
    }

    private companion object {
        const val PAGE_W = 595
        const val PAGE_H = 842
        const val MARGIN = 40f
        const val SIZE_TITLE = 20f
        const val SIZE_H1 = 15f
        const val SIZE_H2 = 12f
        const val SIZE_BODY = 10.5f
        const val SIZE_SMALL = 9f
        const val MAX_CVES = 12
        val GREY = Color.rgb(90, 90, 90)
    }
}
