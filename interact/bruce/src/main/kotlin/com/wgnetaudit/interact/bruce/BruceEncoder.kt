// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

/** Motivo por el que un argumento no vale; la app lo traduce. */
enum class ArgProblem { MISSING, HAS_SPACES, CONTROL_CHARS, NOT_A_NUMBER, OUT_OF_RANGE, NOT_HEX, NOT_A_CHOICE, GAP }

data class ArgError(val index: Int, val arg: BruceArg, val problem: ArgProblem)

sealed interface Encoded {
    /** Línea lista para enviar, sin fin de línea. */
    data class Line(val text: String) : Encoded

    data class Invalid(val errors: List<ArgError>) : Encoded
}

/** Fin de línea al enviar (SPEC-002 §4). */
enum class LineEnding(val bytes: String) { LF("\n"), CRLF("\r\n") }

/**
 * Construye la línea de un comando del catálogo a partir de lo que escribe el usuario (SPEC-002 §5).
 * Nunca deja pasar saltos de línea ni caracteres de control: un argumento no puede colar un segundo comando.
 */
object BruceEncoder {

    fun encode(command: BruceCommand, values: List<String>): Encoded {
        val trimmed = command.args.indices.map { values.getOrNull(it)?.trim().orEmpty() }
        val errors = mutableListOf<ArgError>()
        var lastFilled = -1
        command.args.forEachIndexed { i, arg ->
            val v = trimmed[i]
            if (v.isEmpty()) {
                if (!arg.optional) errors += ArgError(i, arg, ArgProblem.MISSING)
            } else {
                lastFilled = i
                problem(arg, v)?.let { errors += ArgError(i, arg, it) }
            }
        }
        // Los opcionales solo se omiten por el final: rellenar uno exige los anteriores.
        command.args.forEachIndexed { i, arg ->
            if (arg.optional && i < lastFilled && trimmed[i].isEmpty()) errors += ArgError(i, arg, ArgProblem.GAP)
        }
        if (errors.isNotEmpty()) return Encoded.Invalid(errors.sortedBy { it.index })
        val parts = listOf(command.template) + trimmed.take(lastFilled + 1)
        return Encoded.Line(parts.joinToString(" "))
    }

    /** Línea libre escrita a mano: se envía tal cual salvo caracteres de control, que se rechazan. */
    fun freeLine(text: String): String? = text.takeIf { line -> line.none { it.isISOControl() } }

    fun frame(line: String, ending: LineEnding): ByteArray = (line + ending.bytes).toByteArray(Charsets.UTF_8)

    private fun problem(arg: BruceArg, v: String): ArgProblem? {
        if (v.any { it.isISOControl() }) return ArgProblem.CONTROL_CHARS
        if (arg.kind != ArgKind.TEXT && v.any { it.isWhitespace() }) return ArgProblem.HAS_SPACES
        return when (arg.kind) {
            ArgKind.TOKEN, ArgKind.PATH, ArgKind.TEXT -> null
            ArgKind.INT -> {
                val n = v.toLongOrNull() ?: return ArgProblem.NOT_A_NUMBER
                if (n < arg.min || n > arg.max) ArgProblem.OUT_OF_RANGE else null
            }
            ArgKind.HEX -> if (v.removePrefix("0x").removePrefix("0X").let { h -> h.isNotEmpty() && h.all { it.isHex() } }) null else ArgProblem.NOT_HEX
            ArgKind.CHOICE -> if (v in arg.choices) null else ArgProblem.NOT_A_CHOICE
        }
    }

    private fun Char.isHex() = this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}
