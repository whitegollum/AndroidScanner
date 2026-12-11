// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.upnp

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import com.wgnetaudit.interact.net.DefaultUdpExchange
import com.wgnetaudit.interact.net.HttpUrl
import com.wgnetaudit.interact.net.MiniHttpClient
import com.wgnetaudit.interact.net.MiniXml
import com.wgnetaudit.interact.net.UdpExchange
import com.wgnetaudit.interact.net.XmlElement
import java.io.IOException

/** Una redirección de puertos del router hacia la LAN. */
data class PortMapping(
    val remoteHost: String?,
    val externalPort: Int,
    val protocol: String,
    val internalPort: Int,
    val internalClient: String,
    val enabled: Boolean,
    val description: String?,
    /** Segundos; 0 = permanente. */
    val leaseSeconds: Long,
) {
    val permanent: Boolean get() = leaseSeconds == 0L

    /** Expone un servicio delicado a Internet (FR-INT-07). */
    val sensitive: Boolean get() = internalPort in IgdClient.SENSITIVE_PORTS || externalPort in IgdClient.SENSITIVE_PORTS
}

/** Servicio de un dispositivo UPnP: tipo y URL de control. */
data class UpnpService(val type: String, val controlUrl: HttpUrl)

data class IgdDevice(
    val location: HttpUrl,
    val friendlyName: String?,
    val manufacturer: String?,
    val modelName: String?,
    val modelNumber: String?,
    val server: String?,
    val services: List<UpnpService>,
) {
    /** Servicio de conexión WAN con la tabla de redirecciones: IP antes que PPP, la versión más alta primero. */
    val connection: UpnpService?
        get() = services.filter { it.type.contains(":WANIPConnection:") || it.type.contains(":WANPPPConnection:") }
            .sortedWith(compareBy({ !it.type.contains("WANIPConnection") }, { -(it.type.substringAfterLast(':').toIntOrNull() ?: 0) }))
            .firstOrNull()
}

data class IgdReport(
    val device: IgdDevice,
    val externalIp: String?,
    val connectionStatus: String?,
    val uptimeSeconds: Long?,
    val mappings: List<PortMapping>,
    /** Se alcanzó el máximo de entradas leídas. */
    val truncated: Boolean,
    /** El router rechazó leer la tabla (p. ej. 606, acción no autorizada). */
    val mappingsError: UpnpFaultException? = null,
)

/** El servicio SOAP respondió con un error UPnP. */
class UpnpFaultException(val code: Int?, val description: String?) : IOException("Error UPnP ${code ?: "?"}: ${description.orEmpty()}")

/**
 * Cliente UPnP IGD de solo lectura (FR-INT-07): localiza el servicio por SSDP y consulta la IP externa,
 * el estado y la tabla de redirecciones. Nunca añade ni borra redirecciones.
 */
class IgdClient(
    private val host: Ipv4Address,
    private val timeoutMs: Int = 4000,
    private val sockets: SocketFactory = DefaultSocketFactory,
    private val udp: UdpExchange = DefaultUdpExchange,
) {
    private val http = MiniHttpClient(host, timeoutMs, sockets)

    init {
        Targets.requireAuditable(host)
    }

    /** Busca el IGD del host por SSDP; devuelve las `LOCATION` (del propio host) y la cabecera `SERVER`. */
    fun discover(windowMs: Int = SEARCH_WINDOW_MS): List<Pair<HttpUrl, String?>> {
        val found = LinkedHashMap<HttpUrl, String?>()
        for (st in SEARCH_TARGETS) {
            val request = "M-SEARCH * HTTP/1.1\r\nHOST: $SSDP_GROUP:$SSDP_PORT\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: $st\r\n\r\n"
            udp.exchange(host, SSDP_PORT, request.toByteArray(Charsets.US_ASCII), SSDP_GROUP, windowMs).forEach { datagram ->
                val headers = parseSsdp(datagram.toString(Charsets.UTF_8)) ?: return@forEach
                val location = headers["location"]?.let { HttpUrl.parse(it, host) } ?: return@forEach
                found.putIfAbsent(location, headers["server"])
            }
            if (found.isNotEmpty()) break
        }
        return found.map { it.key to it.value }
    }

    /** Descarga y analiza la descripción del dispositivo. */
    fun describe(location: HttpUrl, server: String? = null): IgdDevice {
        val response = http.get(location)
        if (response.status != HTTP_OK) throw ProtocolException("La descripción devolvió HTTP ${response.status}")
        return parseDescription(response.text, location, server)
    }

    /** Busca, describe y consulta el IGD. Nulo si el host no responde a SSDP con un IGD. */
    fun inspect(maxMappings: Int = MAX_MAPPINGS, onProgress: (Int) -> Unit = {}): IgdReport? {
        val candidates = discover()
        if (candidates.isEmpty()) return null
        var lastError: IOException? = null
        for ((location, server) in candidates) {
            val device = try {
                describe(location, server)
            } catch (e: IOException) {
                lastError = e
                continue
            }
            val service = device.connection ?: continue
            return query(device, service, maxMappings, onProgress)
        }
        throw lastError ?: ProtocolException("El router responde a UPnP pero no ofrece el servicio de conexión WAN")
    }

    private fun query(device: IgdDevice, service: UpnpService, maxMappings: Int, onProgress: (Int) -> Unit): IgdReport {
        val externalIp = optional { call(service, "GetExternalIPAddress").textOf("NewExternalIPAddress") }
        val status = optional { call(service, "GetStatusInfo") }
        val mappings = mutableListOf<PortMapping>()
        var truncated = false
        var mappingsError: UpnpFaultException? = null
        for (index in 0..maxMappings) {
            val entry = try {
                call(service, "GetGenericPortMappingEntry", listOf("NewPortMappingIndex" to index.toString()))
            } catch (e: UpnpFaultException) {
                // 713 SpecifiedArrayIndexInvalid marca el final; cualquier otro error corta la lectura y se muestra.
                if (e.code != ARRAY_INDEX_INVALID && e.code != NO_SUCH_ENTRY) mappingsError = e
                break
            }
            if (index == maxMappings) {
                truncated = true
                break
            }
            parseMapping(entry)?.let { mappings += it }
            onProgress(index + 1)
        }
        return IgdReport(
            device = device,
            externalIp = externalIp,
            connectionStatus = status?.textOf("NewConnectionStatus"),
            uptimeSeconds = status?.textOf("NewUptime")?.toLongOrNull(),
            mappings = mappings,
            truncated = truncated,
            mappingsError = mappingsError,
        )
    }

    private inline fun <T> optional(block: () -> T): T? = try {
        block()
    } catch (_: UpnpFaultException) {
        null
    }

    /** Llamada SOAP de lectura; solo se permiten las acciones de [READ_ACTIONS]. */
    internal fun call(service: UpnpService, action: String, args: List<Pair<String, String>> = emptyList()): XmlElement {
        require(action in READ_ACTIONS) { "Acción no permitida: $action" }
        val body = buildString {
            append("<?xml version=\"1.0\"?>")
            append("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">")
            append("<s:Body><u:$action xmlns:u=\"${MiniXml.escape(service.type)}\">")
            args.forEach { (k, v) -> append("<$k>${MiniXml.escape(v)}</$k>") }
            append("</u:$action></s:Body></s:Envelope>")
        }.toByteArray(Charsets.UTF_8)
        Targets.requireSingleLine(service.type, "El tipo de servicio")
        val response = http.post(
            service.controlUrl,
            body,
            mapOf("Content-Type" to "text/xml; charset=\"utf-8\"", "SOAPAction" to "\"${service.type}#$action\""),
        )
        val xml = runCatching { MiniXml.parse(response.text) }.getOrNull()
        if (response.status != HTTP_OK) {
            val error = xml?.find("UPnPError")
            throw UpnpFaultException(error?.textOf("errorCode")?.toIntOrNull(), error?.textOf("errorDescription") ?: "HTTP ${response.status}")
        }
        return xml?.find("${action}Response") ?: throw ProtocolException("Respuesta SOAP sin ${action}Response")
    }

    companion object {
        const val SSDP_GROUP = "239.255.255.250"
        const val SSDP_PORT = 1900
        const val MAX_MAPPINGS = 256
        private const val SEARCH_WINDOW_MS = 2500
        private const val HTTP_OK = 200
        private const val ARRAY_INDEX_INVALID = 713
        private const val NO_SUCH_ENTRY = 714

        private val SEARCH_TARGETS = listOf(
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            "upnp:rootdevice",
        )

        private val READ_ACTIONS = setOf("GetExternalIPAddress", "GetStatusInfo", "GetGenericPortMappingEntry")

        /** Puertos cuya exposición a Internet es especialmente delicada. */
        val SENSITIVE_PORTS = setOf(
            21, 22, 23, 25, 53, 135, 137, 138, 139, 445, 554, 1433, 1883, 2323, 3306, 3389, 5432, 5555, 5900,
            6379, 8291, 9200, 27017, 37777, 8000, 8080, 8443, 80, 443,
        )

        internal fun parseSsdp(text: String): Map<String, String>? {
            val lines = text.split("\r\n", "\n")
            if (!lines.first().startsWith("HTTP/1.1 200") && !lines.first().startsWith("NOTIFY")) return null
            return lines.drop(1).mapNotNull { line ->
                val colon = line.indexOf(':')
                if (colon <= 0) null else line.substring(0, colon).trim().lowercase() to line.substring(colon + 1).trim()
            }.toMap()
        }

        internal fun parseDescription(xml: String, location: HttpUrl, server: String?): IgdDevice {
            val root = MiniXml.parse(xml)
            val base = root.textOf("URLBase")?.let { location.resolve(it) } ?: location
            val device = root.find("device") ?: throw ProtocolException("Descripción UPnP sin dispositivo")
            val services = root.findAll("service").mapNotNull { s ->
                val type = s.textOf("serviceType") ?: return@mapNotNull null
                val control = s.textOf("controlURL")?.let { base.resolve(it) } ?: return@mapNotNull null
                UpnpService(type, control)
            }
            return IgdDevice(
                location = location,
                friendlyName = device.child("friendlyName")?.text?.trim(),
                manufacturer = device.child("manufacturer")?.text?.trim(),
                modelName = device.child("modelName")?.text?.trim(),
                modelNumber = device.child("modelNumber")?.text?.trim()?.ifEmpty { null },
                server = server,
                services = services,
            )
        }

        internal fun parseMapping(entry: XmlElement): PortMapping? {
            val external = entry.textOf("NewExternalPort")?.toIntOrNull() ?: return null
            return PortMapping(
                remoteHost = entry.textOf("NewRemoteHost"),
                externalPort = external,
                protocol = entry.textOf("NewProtocol")?.uppercase() ?: "?",
                internalPort = entry.textOf("NewInternalPort")?.toIntOrNull() ?: external,
                internalClient = entry.textOf("NewInternalClient") ?: "?",
                enabled = entry.textOf("NewEnabled")?.let { it == "1" || it.equals("true", ignoreCase = true) } ?: true,
                description = entry.textOf("NewPortMappingDescription"),
                leaseSeconds = entry.textOf("NewLeaseDuration")?.toLongOrNull() ?: 0L,
            )
        }
    }
}
