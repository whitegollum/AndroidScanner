// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

class RegexTimeoutException : RuntimeException("Tiempo de evaluación de la expresión regular agotado")

/**
 * Evaluación de expresiones regulares con límite de tiempo (§7.4, NFR-07): un banner hostil no puede
 * provocar un backtracking catastrófico (ReDoS). `java.util.regex` lee el texto con `charAt`, así que
 * se envuelve en una secuencia que comprueba el reloj cada cierto número de accesos.
 */
object SafeRegex {
    fun find(regex: Regex, text: String, budgetNanos: Long): MatchResult? =
        regex.find(DeadlineCharSequence(text, System.nanoTime() + budgetNanos))

    private class DeadlineCharSequence(private val inner: CharSequence, private val deadline: Long) : CharSequence {
        private var reads = 0

        override val length: Int get() = inner.length

        override fun get(index: Int): Char {
            if (++reads and CHECK_MASK == 0 && System.nanoTime() > deadline) throw RegexTimeoutException()
            return inner[index]
        }

        override fun subSequence(startIndex: Int, endIndex: Int): CharSequence =
            DeadlineCharSequence(inner.subSequence(startIndex, endIndex), deadline)

        override fun toString(): String = inner.toString()
    }

    private const val CHECK_MASK = 0x3FF
}
