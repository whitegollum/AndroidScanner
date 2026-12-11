// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.ServiceFingerprint

/**
 * Análisis genérico de respuestas HTTP cuando ninguna firma específica casa: producto y versión de
 * la cabecera `Server`, título de la página y realm de autenticación.
 */
internal object HttpAnalyzer {
    private val SERVER = Regex("(?im)^Server:[ \\t]*([^\\r\\n]{1,120})")
    private val PRODUCT_VERSION = Regex("^([A-Za-z][\\w .\\-]{0,40}?)[/ ]v?(\\d+(?:\\.\\d+){0,3}[a-z]?)")
    private val TITLE = Regex("(?is)<title[^>]*>\\s*([^<]{1,100}?)\\s*</title>")
    private val REALM = Regex("(?im)^WWW-Authenticate:[ \\t]*\\w+ realm=\"([^\"]{1,80})\"")
    private val POWERED = Regex("(?im)^X-Powered-By:[ \\t]*([^\\r\\n]{1,60})")

    fun isHttp(response: String): Boolean = response.startsWith("HTTP/1.") || response.startsWith("HTTP/2")

    fun analyze(response: String, secure: Boolean): ServiceFingerprint? {
        if (!isHttp(response)) return null
        val server = SERVER.find(response)?.groupValues?.get(1)?.trim()
        val pv = server?.let { PRODUCT_VERSION.find(it) }
        val extras = listOfNotNull(
            TITLE.find(response)?.groupValues?.get(1)?.trim()?.let { "título «${it.replace(Regex("\\s+"), " ")}»" },
            REALM.find(response)?.groupValues?.get(1)?.let { "pide usuario: «$it»" },
            POWERED.find(response)?.groupValues?.get(1)?.trim()?.let { "X-Powered-By: $it" },
        )
        return ServiceFingerprint(
            service = if (secure) "https" else "http",
            product = pv?.groupValues?.get(1)?.trim() ?: server,
            version = pv?.groupValues?.get(2),
            extraInfo = extras.joinToString(" · ").ifEmpty { null },
            confidence = if (pv != null) Confidence.MEDIUM else Confidence.LOW,
        )
    }

    /** Información complementaria (título, realm) para añadir a una firma que ya casó. */
    fun extras(response: String): String? {
        if (!isHttp(response)) return null
        return listOfNotNull(
            TITLE.find(response)?.groupValues?.get(1)?.trim()?.let { "título «${it.replace(Regex("\\s+"), " ")}»" },
            REALM.find(response)?.groupValues?.get(1)?.let { "pide usuario: «$it»" },
        ).joinToString(" · ").ifEmpty { null }
    }
}
