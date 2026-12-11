// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.iot

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.net.HttpUrl
import com.wgnetaudit.interact.net.MiniHttpClient
import com.wgnetaudit.interact.net.SafeJson
import kotlinx.serialization.json.JsonElement

/** Datos que un dispositivo da sin autenticación: los destacados y la lista completa aplanada. */
data class DeviceInfoReport(
    val url: String,
    /** Campos conocidos, en el orden en que se muestran: clave de texto → valor. */
    val highlights: List<Pair<String, String>>,
    val raw: List<Pair<String, String>>,
    /** La autenticación está desactivada (Shelly) — nulo si no se sabe. */
    val authDisabled: Boolean? = null,
    /** Datos de estado extra (Shelly), si el dispositivo los dio sin credenciales. */
    val status: List<Pair<String, String>>? = null,
    /** El estado pidió credenciales. */
    val statusProtected: Boolean = false,
)

private const val HTTP_OK = 200
private const val HTTP_UNAUTHORIZED = 401

private fun MiniHttpClient.json(url: HttpUrl): Pair<Int, JsonElement?> {
    val response = get(url, mapOf("Accept" to "application/json"))
    return response.status to if (response.status == HTTP_OK) SafeJson.parse(response.text) else null
}

/**
 * Google Cast (FR-INT-12): `/setup/eureka_info` en el puerto 8008, que estos dispositivos sirven sin
 * autenticación a cualquiera de la red.
 */
class CastClient(
    private val host: Ipv4Address,
    private val port: Int = 8008,
    timeoutMs: Int = 5000,
    sockets: SocketFactory = DefaultSocketFactory,
) {
    private val http = MiniHttpClient(host, timeoutMs, sockets, SafeJson.MAX_SIZE)

    fun info(): DeviceInfoReport {
        val url = HttpUrl(host, port, "/setup/eureka_info?params=version,name,build_info,device_info,net,wifi,setup,settings,opt_in,opencast,multizone,detail")
        val (status, json) = http.json(url)
        if (json == null) throw ProtocolException("El dispositivo devolvió HTTP $status")
        return DeviceInfoReport(url.toString(), highlight(json, CAST_FIELDS), SafeJson.flatten(json))
    }

    companion object {
        /** Ruta en el JSON → clave del campo que la app traduce. */
        val CAST_FIELDS = listOf(
            "name" to "name",
            "device_info.manufacturer" to "manufacturer",
            "device_info.model_name" to "model",
            "device_info.product_name" to "product",
            "cast_build_revision" to "firmware",
            "build_version" to "firmware",
            "device_info.mac_address" to "mac",
            "mac_address" to "mac",
            "ip_address" to "ip",
            "ssid" to "ssid",
            "bssid" to "bssid",
            "signal_level" to "signal",
            "uptime" to "uptime",
            "timezone" to "timezone",
            "locale" to "locale",
            "opencast_pin_code" to "pin",
        )
    }
}

/**
 * Shelly (FR-INT-13): `/shelly` (siempre abierto) y el estado si el dispositivo lo da sin credenciales.
 * Solo lectura: no se llama a ningún método que cambie nada.
 */
class ShellyClient(
    private val host: Ipv4Address,
    private val port: Int = 80,
    timeoutMs: Int = 5000,
    sockets: SocketFactory = DefaultSocketFactory,
) {
    private val http = MiniHttpClient(host, timeoutMs, sockets, SafeJson.MAX_SIZE)

    fun info(): DeviceInfoReport {
        val url = HttpUrl(host, port, "/shelly")
        val (code, json) = http.json(url)
        if (json == null) throw ProtocolException("El dispositivo devolvió HTTP $code")
        val gen = SafeJson.path(json, "gen")?.toIntOrNull() ?: 1
        val authEnabled = SafeJson.path(json, if (gen >= 2) "auth_en" else "auth")?.toBooleanStrictOrNull()
        val statusUrl = HttpUrl(host, port, if (gen >= 2) "/rpc/Shelly.GetStatus" else "/status")
        val (statusCode, status) = try {
            http.json(statusUrl)
        } catch (_: ProtocolException) {
            0 to null
        }
        return DeviceInfoReport(
            url = url.toString(),
            highlights = highlight(json, SHELLY_FIELDS) + listOf("generation" to gen.toString()),
            raw = SafeJson.flatten(json),
            authDisabled = authEnabled?.not(),
            status = status?.let { SafeJson.flatten(it, MAX_STATUS) },
            statusProtected = statusCode == HTTP_UNAUTHORIZED,
        )
    }

    companion object {
        private const val MAX_STATUS = 120
        val SHELLY_FIELDS = listOf(
            "name" to "name",
            "app" to "product",
            "type" to "model",
            "model" to "model",
            "id" to "id",
            "mac" to "mac",
            "ver" to "firmware",
            "fw" to "firmware",
            "fw_id" to "build",
        )
    }
}

/** Valores de las rutas conocidas, sin repetir clave (gana la primera que exista). */
internal fun highlight(json: JsonElement, fields: List<Pair<String, String>>): List<Pair<String, String>> {
    val seen = mutableSetOf<String>()
    return fields.mapNotNull { (path, key) ->
        if (key in seen) return@mapNotNull null
        SafeJson.path(json, path)?.takeIf { it.isNotBlank() }?.let { seen += key; key to it }
    }
}
