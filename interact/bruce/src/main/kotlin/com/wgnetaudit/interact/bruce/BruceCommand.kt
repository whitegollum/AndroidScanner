// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

/** Categorías de la paleta (SPEC-002 §6.4). */
enum class BruceCategory { SYSTEM, POWER, INFRARED, SUB_GHZ, STORAGE, GPIO, AUDIO, SCRIPTS }

/** Tipo de un argumento: decide cómo se valida antes de enviar. */
enum class ArgKind {
    /** Una palabra sin espacios. */
    TOKEN,

    /** Entero decimal dentro de [BruceArg.min]..[BruceArg.max]. */
    INT,

    /** Dígitos hexadecimales (valores decodificados de IR y RF). */
    HEX,

    /** Uno de [BruceArg.choices]. */
    CHOICE,

    /** Ruta en la SD o LittleFS del dispositivo; Bruce no admite espacios en los nombres. */
    PATH,

    /** Texto libre con espacios; solo puede ser el último argumento. */
    TEXT,
}

/** Argumento de un comando. [name] es también la etiqueta que ve el usuario (en la sintaxis de la CLI). */
data class BruceArg(
    val name: String,
    val kind: ArgKind = ArgKind.TOKEN,
    val optional: Boolean = false,
    val choices: List<String> = emptyList(),
    val min: Long = Long.MIN_VALUE,
    val max: Long = Long.MAX_VALUE,
    /** Ejemplo de valor, solo como pista en el campo; nunca se envía si el usuario no lo escribe. */
    val hint: String? = null,
)

/**
 * Comando de la CLI de Bruce modelado como datos (SPEC-002 §5). [template] lleva las palabras fijas; los
 * argumentos se añaden detrás en orden, separados por un espacio.
 */
data class BruceCommand(
    /** Identificador estable; la app lo usa para buscar el texto de ayuda traducido. */
    val id: String,
    val category: BruceCategory,
    val template: String,
    val args: List<BruceArg> = emptyList(),
    /** Afecta al estado del dispositivo (reinicio, borrado): la app pide confirmación antes de enviar. */
    val confirm: Boolean = false,
) {
    init {
        require(template.isNotBlank() && template.none { it.isISOControl() }) { "Plantilla no válida: $id" }
        val text = args.indexOfFirst { it.kind == ArgKind.TEXT }
        require(text == -1 || text == args.lastIndex) { "TEXT solo puede ir al final: $id" }
        val firstOptional = args.indexOfFirst { it.optional }
        require(firstOptional == -1 || args.drop(firstOptional).all { it.optional }) { "Los opcionales van al final: $id" }
        require(args.none { it.kind == ArgKind.CHOICE && it.choices.isEmpty() }) { "CHOICE sin opciones: $id" }
    }

    /** Sintaxis legible: `ir tx <protocol> <address> <value>`, con los opcionales entre corchetes. */
    val syntax: String
        get() = (listOf(template) + args.map { if (it.optional) "[${it.name}]" else "<${it.name}>" }).joinToString(" ")
}
