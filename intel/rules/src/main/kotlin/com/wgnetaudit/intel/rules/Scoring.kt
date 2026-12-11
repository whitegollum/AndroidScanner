// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.rules

import com.wgnetaudit.core.model.audit.Assessment
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.audit.Grade
import com.wgnetaudit.core.model.discovery.Confidence

/**
 * Nota de la red (SPEC-001 FR-RISK-03):
 * `score = 100 − min(100, Σ peso(gravedad) · factor(confianza))`, sin contar los riesgos aceptados.
 * Un solo hallazgo crítico abierto limita la nota a D.
 */
object Scoring {
    private val WEIGHT = mapOf(
        FindingSeverity.CRITICAL to 40.0, FindingSeverity.HIGH to 20.0, FindingSeverity.MEDIUM to 8.0,
        FindingSeverity.LOW to 2.0, FindingSeverity.INFO to 0.0,
    )
    private val FACTOR = mapOf(Confidence.HIGH to 1.0, Confidence.MEDIUM to 0.6, Confidence.LOW to 0.3)

    fun assess(findings: List<Finding>): Assessment {
        val open = findings.filter { !it.accepted }
        val penalty = open.sumOf { WEIGHT.getValue(it.severity) * FACTOR.getValue(it.confidence) }
        val score = (100 - minOf(100.0, penalty)).toInt()
        var grade = gradeFor(score)
        if (open.any { it.severity == FindingSeverity.CRITICAL } && grade < Grade.D) grade = Grade.D
        return Assessment(findings, score, grade)
    }

    fun gradeFor(score: Int): Grade = when {
        score >= 90 -> Grade.A
        score >= 80 -> Grade.B
        score >= 70 -> Grade.C
        score >= 55 -> Grade.D
        score >= 40 -> Grade.E
        else -> Grade.F
    }

    /** Aplica los riesgos aceptados por el usuario (FR-RISK-04) y calcula la nota. */
    fun assess(findings: List<Finding>, accepted: Map<String, String>): Assessment =
        assess(findings.map { f -> accepted[f.key]?.let { f.copy(acceptedReason = it) } ?: f })
}
