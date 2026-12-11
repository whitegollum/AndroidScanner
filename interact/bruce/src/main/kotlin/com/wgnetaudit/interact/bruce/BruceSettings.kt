// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import kotlinx.coroutines.flow.Flow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Comando guardado por el usuario (catálogo ampliable, SPEC-002 §5). [line] se envía tal cual. */
@Serializable
data class UserCommand(val name: String, val line: String)

/** Ajustes de la consola (SPEC-002 §6.5). */
@Serializable
data class BruceSettings(
    val baudRate: Int = DEFAULT_BAUD,
    val crlf: Boolean = false,
    val localEcho: Boolean = true,
    /** Conectar sin preguntar al enchufar una placa Bruce con la pantalla abierta. */
    val autoConnect: Boolean = false,
    /** Líneas que conserva la salida; las más antiguas se descartan. */
    val maxLines: Int = DEFAULT_MAX_LINES,
    /** El usuario ha confirmado que solo controla hardware propio (§6.2). */
    val consentAccepted: Boolean = false,
    val userCommands: List<UserCommand> = emptyList(),
    /** Registrar todo lo enviado y recibido con marcas de tiempo, para exportarlo (diagnóstico). */
    val diagnostics: Boolean = false,
    /**
     * Pedir la pantalla completa (`display dump`) al entrar en la réplica. Desactivado por defecto: en el firmware
     * probado (2026-11-21) ese comando provoca un pánico (LoadProhibited) y reinicia el dispositivo.
     */
    val mirrorDump: Boolean = false,
    /** Espera entre el volcado y `display start`, para no solaparlos en el dispositivo. */
    val mirrorStartDelayMs: Int = 0,
) {
    /** Valores fuera de las opciones (de una versión anterior o editados) vuelven al valor por defecto. */
    fun sanitized(): BruceSettings = copy(
        baudRate = baudRate.takeIf { it in BAUD_RATES } ?: DEFAULT_BAUD,
        maxLines = maxLines.takeIf { it in BUFFER_LINES } ?: DEFAULT_MAX_LINES,
        userCommands = userCommands.filter { UserCommands.problem(it.name, it.line) == null }.take(UserCommands.MAX),
        mirrorStartDelayMs = mirrorStartDelayMs.takeIf { it in START_DELAYS } ?: 0,
    )

    /** Resumen de una línea para la cabecera del fichero de diagnóstico. */
    fun summary(): String =
        "baud=$baudRate, crlf=$crlf, echo=$localEcho, autoConnect=$autoConnect, mirrorDump=$mirrorDump, startDelayMs=$mirrorStartDelayMs"

    companion object {
        const val DEFAULT_BAUD = 115_200
        const val DEFAULT_MAX_LINES = 2_000

        /** Con USB-CDC nativo (D-B06) la velocidad no importa; cuenta en los puentes UART. */
        val BAUD_RATES = listOf(9_600, 19_200, 38_400, 57_600, 115_200, 230_400, 460_800, 921_600)
        val BUFFER_LINES = listOf(500, 2_000, 5_000, 10_000)
        val START_DELAYS = listOf(0, 500, 1_000, 2_000)

        private val json = Json { ignoreUnknownKeys = true }

        fun decode(text: String?): BruceSettings =
            text?.let { runCatching { json.decodeFromString(serializer(), it) }.getOrNull() }?.sanitized() ?: BruceSettings()

        fun encode(settings: BruceSettings): String = json.encodeToString(serializer(), settings)
    }
}

/** Persistencia de los ajustes; la implementación vive en la base de datos cifrada. */
interface BruceSettingsStore {
    val settings: Flow<BruceSettings>

    suspend fun update(change: (BruceSettings) -> BruceSettings)
}

enum class UserCommandProblem { EMPTY_NAME, NAME_TOO_LONG, EMPTY_LINE, CONTROL_CHARS, DUPLICATE, TOO_MANY }

/** Reglas de los comandos propios. */
object UserCommands {
    const val MAX = 30
    const val MAX_NAME = 40

    fun problem(name: String, line: String, existing: List<UserCommand> = emptyList()): UserCommandProblem? = when {
        name.isBlank() -> UserCommandProblem.EMPTY_NAME
        name.trim().length > MAX_NAME -> UserCommandProblem.NAME_TOO_LONG
        line.isBlank() -> UserCommandProblem.EMPTY_LINE
        BruceEncoder.freeLine(line) == null || name.any { it.isISOControl() } -> UserCommandProblem.CONTROL_CHARS
        existing.any { it.name.equals(name.trim(), ignoreCase = true) } -> UserCommandProblem.DUPLICATE
        existing.size >= MAX -> UserCommandProblem.TOO_MANY
        else -> null
    }
}
