// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery.codec

import com.wgnetaudit.core.model.discovery.UpnpInfo

data class SsdpResponse(val location: String?, val server: String?, val st: String?, val usn: String?)

object SsdpCodec {
    const val MULTICAST_ADDRESS = "239.255.255.250"
    const val PORT = 1900
    private const val MAX_TAG_VALUE = 256

    fun encodeSearch(mxSeconds: Int, searchTarget: String = "ssdp:all"): ByteArray = (
        "M-SEARCH * HTTP/1.1\r\n" +
            "HOST: $MULTICAST_ADDRESS:$PORT\r\n" +
            "MAN: \"ssdp:discover\"\r\n" +
            "MX: $mxSeconds\r\n" +
            "ST: $searchTarget\r\n" +
            "USER-AGENT: Android/WGnetAudit UPnP/1.1\r\n\r\n"
        ).toByteArray(Charsets.US_ASCII)

    /** Parsea una respuesta HTTPU a M-SEARCH; nulo si no lo es. */
    fun decodeResponse(buf: ByteArray, length: Int): SsdpResponse? {
        val text = String(buf, 0, length.coerceAtMost(buf.size), Charsets.ISO_8859_1)
        val lines = text.split("\r\n", "\n")
        if (lines.isEmpty() || !lines[0].startsWith("HTTP/1.", ignoreCase = true) || !lines[0].contains(" 200")) return null
        val headers = parseHeaders(lines.drop(1))
        return SsdpResponse(headers["location"], headers["server"], headers["st"], headers["usn"])
    }

    internal fun parseHeaders(lines: List<String>): Map<String, String> = buildMap {
        for (line in lines) {
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val key = line.substring(0, colon).trim().lowercase()
            if (key !in this) put(key, line.substring(colon + 1).trim().take(MAX_TAG_VALUE))
        }
    }

    /**
     * Extrae los datos del dispositivo raíz de un XML de descripción UPnP.
     * No se usa un parser XML: los documentos con DTD o entidades se rechazan (anti-XXE, NFR-07)
     * y solo se leen etiquetas simples con valores acotados.
     */
    fun parseDeviceDescription(xml: String, server: String?): UpnpInfo? {
        if (xml.contains("<!DOCTYPE", ignoreCase = true) || xml.contains("<!ENTITY", ignoreCase = true)) return null
        val info = UpnpInfo(
            friendlyName = tag(xml, "friendlyName"),
            manufacturer = tag(xml, "manufacturer"),
            modelName = tag(xml, "modelName"),
            modelNumber = tag(xml, "modelNumber"),
            deviceType = tag(xml, "deviceType"),
            udn = tag(xml, "UDN"),
            server = server,
        )
        return info.takeIf { listOfNotNull(it.friendlyName, it.manufacturer, it.modelName, it.deviceType, it.udn).isNotEmpty() }
    }

    private fun tag(xml: String, name: String): String? {
        val regex = Regex("<(?:[A-Za-z0-9_]+:)?$name>\\s*([^<]{1,$MAX_TAG_VALUE})\\s*</(?:[A-Za-z0-9_]+:)?$name>")
        return regex.find(xml)?.groupValues?.get(1)?.trim()?.let(::unescape)?.takeIf { it.isNotEmpty() }
    }

    private fun unescape(s: String): String = s
        .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
        .replace("&apos;", "'").replace("&amp;", "&")
}
