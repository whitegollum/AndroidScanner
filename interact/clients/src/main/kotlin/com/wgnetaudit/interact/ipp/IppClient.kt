// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.ipp

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.net.HttpUrl
import com.wgnetaudit.interact.net.MiniHttpClient
import java.io.ByteArrayOutputStream

/** Lo que interesa de una impresora IPP (FR-INT-18). */
data class IppPrinterInfo(
    val makeAndModel: String?,
    val firmware: String?,
    val name: String?,
    /** Alguna URI ofrecida usa TLS (`ipps://` o `uri-security-supported` = `tls`). Nulo si no lo anuncia. */
    val secure: Boolean?,
)

/** Codificación binaria de IPP/1.1 y 2.0 (RFC 8010) limitada a lo que necesita `Get-Printer-Attributes`. */
object IppCodec {
    const val OP_GET_PRINTER_ATTRIBUTES = 0x000B
    private const val TAG_OPERATION = 0x01
    private const val TAG_END = 0x03
    private const val TAG_KEYWORD = 0x44
    private const val TAG_URI = 0x45
    private const val TAG_CHARSET = 0x47
    private const val TAG_LANGUAGE = 0x48
    private const val MAX_ATTRIBUTES = 64
    private const val MAX_VALUES = 32
    private const val MAX_VALUE = 1024

    val REQUESTED = listOf(
        "printer-make-and-model", "printer-firmware-string-version", "printer-name", "printer-uri-supported", "uri-security-supported",
    )

    fun getPrinterAttributes(printerUri: String, requestId: Int = 1): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(2)
        out.write(0)
        out.u16(OP_GET_PRINTER_ATTRIBUTES)
        out.u32(requestId)
        out.write(TAG_OPERATION)
        out.attribute(TAG_CHARSET, "attributes-charset", "utf-8")
        out.attribute(TAG_LANGUAGE, "attributes-natural-language", "en")
        out.attribute(TAG_URI, "printer-uri", printerUri)
        REQUESTED.forEachIndexed { i, keyword -> out.attribute(TAG_KEYWORD, if (i == 0) "requested-attributes" else "", keyword) }
        out.write(TAG_END)
        return out.toByteArray()
    }

    /** Estado de la respuesta y atributos (nombre → valores en texto). Los valores binarios se ignoran. */
    fun decode(body: ByteArray): Pair<Int, Map<String, List<String>>> {
        if (body.size < 8) throw ProtocolException("Respuesta IPP truncada")
        val status = ((body[2].toInt() and 0xFF) shl 8) or (body[3].toInt() and 0xFF)
        val attributes = LinkedHashMap<String, MutableList<String>>()
        var pos = 8
        var current: String? = null
        fun u16(at: Int): Int {
            if (at + 2 > body.size) throw ProtocolException("Atributo IPP truncado")
            return ((body[at].toInt() and 0xFF) shl 8) or (body[at + 1].toInt() and 0xFF)
        }
        while (pos < body.size) {
            val tag = body[pos].toInt() and 0xFF
            pos++
            if (tag == TAG_END) break
            if (tag < 0x10) continue // delimitador de grupo
            val nameLength = u16(pos)
            pos += 2
            if (pos + nameLength > body.size) throw ProtocolException("Nombre IPP truncado")
            val name = String(body, pos, nameLength, Charsets.UTF_8)
            pos += nameLength
            val valueLength = u16(pos)
            pos += 2
            if (pos + valueLength > body.size) throw ProtocolException("Valor IPP truncado")
            if (nameLength > 0) {
                current = name
                if (attributes.size >= MAX_ATTRIBUTES && name !in attributes) current = null
            }
            val key = current
            // Texto: 0x41-0x49 (text, name, keyword, uri, charset, language, mimeType) con o sin idioma.
            if (key != null && tag in 0x41..0x49 && valueLength <= MAX_VALUE) {
                val values = attributes.getOrPut(key) { mutableListOf() }
                if (values.size < MAX_VALUES) values += String(body, pos, valueLength, Charsets.UTF_8)
            }
            pos += valueLength
        }
        return status to attributes
    }

    fun info(attributes: Map<String, List<String>>): IppPrinterInfo {
        fun one(name: String) = attributes[name]?.firstOrNull()?.trim()?.takeIf { it.isNotEmpty() }?.take(MAX_TEXT)
        val uris = attributes["printer-uri-supported"].orEmpty()
        val security = attributes["uri-security-supported"].orEmpty()
        val secure = when {
            uris.isEmpty() && security.isEmpty() -> null
            else -> uris.any { it.startsWith("ipps:", ignoreCase = true) } || security.any { it.equals("tls", ignoreCase = true) }
        }
        return IppPrinterInfo(one("printer-make-and-model"), one("printer-firmware-string-version"), one("printer-name"), secure)
    }

    private const val MAX_TEXT = 120

    private fun ByteArrayOutputStream.u16(v: Int) {
        write((v ushr 8) and 0xFF)
        write(v and 0xFF)
    }

    private fun ByteArrayOutputStream.u32(v: Int) {
        u16(v ushr 16)
        u16(v and 0xFFFF)
    }

    private fun ByteArrayOutputStream.attribute(tag: Int, name: String, value: String) {
        val n = name.toByteArray(Charsets.UTF_8)
        val v = value.toByteArray(Charsets.UTF_8)
        write(tag)
        u16(n.size)
        write(n)
        u16(v.size)
        write(v)
    }
}

/** Consulta de atributos de una impresora por IPP sobre HTTP (FR-INT-18). Solo lee. */
class IppClient(
    private val host: Ipv4Address,
    private val port: Int = DEFAULT_PORT,
    private val timeoutMs: Int = 4000,
    private val sockets: SocketFactory = DefaultSocketFactory,
) {
    /** Prueba las rutas habituales; nulo si ninguna responde como impresora IPP. */
    fun info(): IppPrinterInfo? {
        val http = MiniHttpClient(host, timeoutMs, sockets, MAX_BODY)
        for (path in PATHS) {
            val uri = "ipp://$host" + (if (port == DEFAULT_PORT) "" else ":$port") + path
            val response = try {
                http.post(HttpUrl(host, port, path), IppCodec.getPrinterAttributes(uri), mapOf("Content-Type" to "application/ipp"))
            } catch (_: ProtocolException) {
                continue // respuesta no HTTP o demasiado grande en esta ruta; un fallo de conexión sí se propaga
            }
            if (response.status != HTTP_OK || response.header("content-type")?.startsWith("application/ipp") != true) continue
            val (status, attributes) = try {
                IppCodec.decode(response.body)
            } catch (_: ProtocolException) {
                continue
            }
            if (status > IPP_SUCCESS_MAX) continue
            val info = IppCodec.info(attributes)
            if (info.makeAndModel != null || info.name != null || info.secure != null) return info
        }
        return null
    }

    companion object {
        const val DEFAULT_PORT = 631
        private const val HTTP_OK = 200
        private const val IPP_SUCCESS_MAX = 0x00FF
        private const val MAX_BODY = 262_144
        private val PATHS = listOf("/ipp/print", "/ipp", "/")
    }
}
