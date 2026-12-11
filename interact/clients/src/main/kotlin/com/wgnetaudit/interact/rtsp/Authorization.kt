// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.rtsp

import java.security.MessageDigest
import java.util.Base64

/** Cabecera `Authorization` para RTSP/HTTP: Digest (RFC 7616, MD5 y SHA-256) o Basic. */
object Authorization {
    /** Elige el mejor reto de los `WWW-Authenticate` recibidos: Digest antes que Basic. */
    fun build(challenges: List<String>, method: String, uri: String, credentials: Credentials, cnonce: String): String? {
        val digest = challenges.firstOrNull { it.trim().startsWith("Digest", ignoreCase = true) }
        if (digest != null) return digest(parseParams(digest.trim().substring(DIGEST.length)), method, uri, credentials, cnonce)
        if (challenges.any { it.trim().startsWith("Basic", ignoreCase = true) }) {
            val token = Base64.getEncoder().encodeToString("${credentials.user}:${credentials.password}".toByteArray(Charsets.UTF_8))
            return "Basic $token"
        }
        return null
    }

    internal fun digest(params: Map<String, String>, method: String, uri: String, c: Credentials, cnonce: String): String? {
        val realm = params["realm"] ?: return null
        val nonce = params["nonce"] ?: return null
        val algorithm = params["algorithm"] ?: "MD5"
        val hash: (String) -> String = when (algorithm.uppercase()) {
            "MD5" -> { s -> hex("MD5", s) }
            "SHA-256" -> { s -> hex("SHA-256", s) }
            else -> return null
        }
        val qop = params["qop"]?.split(',')?.map { it.trim() }?.firstOrNull { it.equals("auth", ignoreCase = true) }
        val ha1 = hash("${c.user}:$realm:${c.password}")
        val ha2 = hash("$method:$uri")
        val nc = "00000001"
        val response = if (qop != null) hash("$ha1:$nonce:$nc:$cnonce:$qop:$ha2") else hash("$ha1:$nonce:$ha2")
        return buildString {
            append("Digest username=\"${quote(c.user)}\", realm=\"${quote(realm)}\", nonce=\"${quote(nonce)}\", uri=\"$uri\", response=\"$response\"")
            if (params.containsKey("algorithm")) append(", algorithm=$algorithm")
            params["opaque"]?.let { append(", opaque=\"${quote(it)}\"") }
            if (qop != null) append(", qop=$qop, nc=$nc, cnonce=\"$cnonce\"")
        }
    }

    /** `realm="a b", nonce="x", qop="auth,auth-int"` → mapa (claves en minúsculas). */
    internal fun parseParams(text: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        var i = 0
        while (i < text.length && result.size < MAX_PARAMS) {
            while (i < text.length && (text[i] == ',' || text[i].isWhitespace())) i++
            val eq = text.indexOf('=', i)
            if (eq < 0) break
            val key = text.substring(i, eq).trim().lowercase()
            i = eq + 1
            val value: String
            if (i < text.length && text[i] == '"') {
                val sb = StringBuilder()
                i++
                while (i < text.length && text[i] != '"') {
                    if (text[i] == '\\' && i + 1 < text.length) i++
                    sb.append(text[i])
                    i++
                }
                i++
                value = sb.toString()
            } else {
                val end = text.indexOf(',', i).let { if (it < 0) text.length else it }
                value = text.substring(i, end).trim()
                i = end
            }
            if (key.isNotEmpty()) result[key] = value
        }
        return result
    }

    private fun quote(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"")

    private fun hex(algorithm: String, s: String): String =
        MessageDigest.getInstance(algorithm).digest(s.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    private const val DIGEST = "Digest"
    private const val MAX_PARAMS = 32
}
