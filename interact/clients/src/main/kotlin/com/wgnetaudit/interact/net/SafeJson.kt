// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.net

import com.wgnetaudit.interact.ProtocolException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** JSON recibido de un dispositivo: con límite de tamaño y de anidamiento antes de analizarlo (FR-INT-06). */
object SafeJson {
    const val MAX_SIZE = 262_144
    private const val MAX_DEPTH = 32
    private const val MAX_ENTRIES = 300

    fun parse(text: String): JsonElement {
        if (text.length > MAX_SIZE) throw ProtocolException("JSON demasiado grande")
        var depth = 0
        var inString = false
        var escaped = false
        for (c in text) {
            when {
                escaped -> escaped = false
                inString && c == '\\' -> escaped = true
                c == '"' -> inString = !inString
                !inString && (c == '{' || c == '[') -> if (++depth > MAX_DEPTH) throw ProtocolException("JSON demasiado anidado")
                !inString && (c == '}' || c == ']') -> depth--
            }
        }
        return try {
            Json.parseToJsonElement(text)
        } catch (e: SerializationException) {
            throw ProtocolException("JSON no válido: ${e.message?.take(80)}")
        } catch (e: IllegalArgumentException) {
            throw ProtocolException("JSON no válido: ${e.message?.take(80)}")
        }
    }

    /** Aplana el JSON a pares `ruta = valor` (p. ej. `device_info.model_name = Chromecast`). */
    fun flatten(element: JsonElement, max: Int = MAX_ENTRIES): List<Pair<String, String>> = buildList {
        fun walk(prefix: String, e: JsonElement) {
            if (size >= max) return
            when (e) {
                is JsonObject -> e.forEach { (k, v) -> walk(if (prefix.isEmpty()) k else "$prefix.$k", v) }
                is JsonArray -> e.forEachIndexed { i, v -> walk("$prefix[$i]", v) }
                is JsonNull -> Unit
                is JsonPrimitive -> add(prefix to e.content.take(MAX_VALUE))
            }
        }
        walk("", element)
    }

    /** Valor de una ruta con puntos; nulo si no existe o es nulo. */
    fun path(element: JsonElement, path: String): String? {
        var current: JsonElement = element
        for (key in path.split('.')) {
            current = (current as? JsonObject)?.get(key) ?: return null
        }
        return (current as? JsonPrimitive)?.takeIf { current !is JsonNull }?.content
    }

    private const val MAX_VALUE = 500
}
