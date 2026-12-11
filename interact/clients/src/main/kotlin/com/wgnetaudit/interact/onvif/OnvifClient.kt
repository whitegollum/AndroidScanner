// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.onvif

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import com.wgnetaudit.interact.net.DefaultUdpExchange
import com.wgnetaudit.interact.net.HttpResponse
import com.wgnetaudit.interact.net.HttpUrl
import com.wgnetaudit.interact.net.MiniHttpClient
import com.wgnetaudit.interact.net.MiniXml
import com.wgnetaudit.interact.net.UdpExchange
import com.wgnetaudit.interact.net.XmlElement
import com.wgnetaudit.interact.rtsp.Authorization
import com.wgnetaudit.interact.rtsp.Credentials
import java.io.IOException
import java.net.URI
import java.net.URISyntaxException
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.UUID

data class OnvifDeviceInfo(val manufacturer: String?, val model: String?, val firmware: String?, val serial: String?, val hardwareId: String?)

/** URL RTSP de un perfil, ya apuntando al host auditado y sin credenciales. */
data class OnvifStream(val port: Int, val path: String, val display: String)

data class OnvifProfile(val token: String, val name: String?, val encoding: String?, val width: Int?, val height: Int?, val stream: OnvifStream?)

data class OnvifReport(
    val endpoint: HttpUrl,
    /** El servicio se encontró por WS-Discovery (si no, en una ruta conocida). */
    val discovered: Boolean,
    val scopes: List<String>,
    /** Segundos que adelanta (+) o atrasa (−) el reloj de la cámara. */
    val clockSkewSeconds: Long?,
    val info: OnvifDeviceInfo?,
    /** La cámara entrega su información sin credenciales (FR-INT-09). */
    val infoWithoutCredentials: Boolean,
    /** Alguna consulta exigió credenciales que no se dieron o no valían. */
    val authRequired: Boolean,
    val profiles: List<OnvifProfile>,
) {
    /** Nombre y hardware que anuncian los `Scopes` de WS-Discovery. */
    fun scope(kind: String): String? = scopes.firstOrNull { it.startsWith("onvif://www.onvif.org/$kind/") }
        ?.substringAfter("onvif://www.onvif.org/$kind/")
        ?.let { runCatching { java.net.URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) }
}

/** El servicio respondió con un fallo SOAP o un error HTTP. */
class OnvifFaultException(val status: Int, val subcode: String?, val reason: String?) :
    IOException("ONVIF ${subcode ?: status}: ${reason.orEmpty()}") {
    val notAuthorized: Boolean
        get() = status == HTTP_UNAUTHORIZED || subcode?.contains("NotAuthorized", ignoreCase = true) == true ||
            reason?.contains("not authorized", ignoreCase = true) == true

    private companion object {
        const val HTTP_UNAUTHORIZED = 401
    }
}

/** No se encontró ningún servicio ONVIF en el host. */
class OnvifNotFoundException : IOException("No responde ningún servicio ONVIF")

/**
 * Cliente ONVIF de solo lectura (FR-INT-09): localiza el servicio, lee la información del dispositivo y
 * obtiene las URL RTSP reales de sus perfiles. Toda URL se reescribe al host auditado (FR-INT-06.6).
 */
class OnvifClient(
    private val host: Ipv4Address,
    private val port: Int = 80,
    private val timeoutMs: Int = 5000,
    private val sockets: SocketFactory = DefaultSocketFactory,
    private val udp: UdpExchange = DefaultUdpExchange,
    private val random: SecureRandom = SecureRandom(),
    private val now: () -> Instant = Instant::now,
    private val fallbackPorts: List<Int> = FALLBACK_PORTS,
) {
    private val http = MiniHttpClient(host, timeoutMs, sockets)
    private var clockOffsetSeconds = 0L
    private var streamDenied = false

    init {
        Targets.requireAuditable(host)
    }

    /** WS-Discovery: `XAddrs` (reescritas al host) y `Scopes` de la cámara. */
    fun discover(windowMs: Int = DISCOVERY_WINDOW_MS): Pair<List<HttpUrl>, List<String>> {
        val probe = probeMessage(UUID.randomUUID().toString()).toByteArray(Charsets.UTF_8)
        val addresses = LinkedHashSet<HttpUrl>()
        val scopes = LinkedHashSet<String>()
        udp.exchange(host, WS_DISCOVERY_PORT, probe, WS_DISCOVERY_GROUP, windowMs).forEach { datagram ->
            val xml = runCatching { MiniXml.parse(datagram.toString(Charsets.UTF_8)) }.getOrNull() ?: return@forEach
            xml.findAll("ProbeMatch").forEach { match ->
                match.textOf("XAddrs")?.split(WHITESPACE)?.mapNotNull { HttpUrl.parseAnyHost(it)?.onHost(host) }?.let(addresses::addAll)
                match.textOf("Scopes")?.split(WHITESPACE)?.filter { it.isNotBlank() }?.take(MAX_SCOPES)?.let(scopes::addAll)
            }
        }
        return addresses.toList() to scopes.toList()
    }

    /** Recorre todo lo que la cámara permite leer con las credenciales dadas (o sin ellas). */
    fun inspect(credentials: Credentials?, onStep: (Step) -> Unit = {}): OnvifReport {
        credentials?.let { Targets.requireSingleLine(it.user, "El usuario") }
        onStep(Step.DISCOVERY)
        val (discovered, scopes) = discover()
        val candidates = LinkedHashSet<HttpUrl>(discovered)
        (listOf(port) + fallbackPorts).forEach { candidates += HttpUrl(host, it, DEVICE_PATH) }
        var endpoint: HttpUrl? = null
        var skew: Long? = null
        for (url in candidates.take(MAX_CANDIDATES)) {
            val result = try {
                probeEndpoint(url)
            } catch (_: IOException) {
                continue
            }
            endpoint = url
            skew = result
            break
        }
        endpoint ?: throw OnvifNotFoundException()
        skew?.let { clockOffsetSeconds = it }

        onStep(Step.DEVICE)
        var authRequired = false
        var openInfo = false
        val info = try {
            deviceInformation(endpoint, null).also { openInfo = true }
        } catch (e: OnvifFaultException) {
            if (!e.notAuthorized) throw e
            authRequired = credentials == null
            credentials?.let {
                try {
                    deviceInformation(endpoint, it)
                } catch (e2: OnvifFaultException) {
                    if (!e2.notAuthorized) throw e2
                    authRequired = true
                    null
                }
            }
        }

        onStep(Step.PROFILES)
        streamDenied = false
        val profiles = try {
            val media = mediaAddress(endpoint, credentials) ?: endpoint
            profiles(media, credentials)
        } catch (e: OnvifFaultException) {
            if (!e.notAuthorized) throw e
            authRequired = true
            emptyList()
        }
        if (streamDenied) authRequired = true
        return OnvifReport(endpoint, endpoint in discovered, scopes, skew, info, openInfo, authRequired, profiles)
    }

    enum class Step { DISCOVERY, DEVICE, PROFILES }

    /** Comprueba que hay un servicio ONVIF y devuelve el desfase de reloj, si lo da sin credenciales. */
    internal fun probeEndpoint(url: HttpUrl): Long? = try {
        val response = call(url, DEVICE_NS, "GetSystemDateAndTime", "", null)
        parseSkew(response, now())
    } catch (e: OnvifFaultException) {
        // Un fallo SOAP también demuestra que ahí hay un servicio ONVIF.
        if (e.subcode == null && e.reason == null && !e.notAuthorized) throw e
        null
    }

    internal fun deviceInformation(url: HttpUrl, credentials: Credentials?): OnvifDeviceInfo {
        val r = call(url, DEVICE_NS, "GetDeviceInformation", "", credentials)
        return OnvifDeviceInfo(r.textOf("Manufacturer"), r.textOf("Model"), r.textOf("FirmwareVersion"), r.textOf("SerialNumber"), r.textOf("HardwareId"))
    }

    internal fun mediaAddress(url: HttpUrl, credentials: Credentials?): HttpUrl? {
        val r = call(url, DEVICE_NS, "GetCapabilities", "<Category>All</Category>", credentials)
        return r.find("Capabilities")?.child("Media")?.textOf("XAddr")?.let { HttpUrl.parseAnyHost(it)?.onHost(host) }
    }

    internal fun profiles(media: HttpUrl, credentials: Credentials?): List<OnvifProfile> {
        val r = call(media, MEDIA_NS, "GetProfiles", "", credentials)
        return r.children("Profiles").take(MAX_PROFILES).mapNotNull { p ->
            val token = p.attribute("token") ?: return@mapNotNull null
            val encoder = p.child("VideoEncoderConfiguration")
            val stream = try {
                streamUri(media, token, credentials)
            } catch (e: OnvifFaultException) {
                if (e.notAuthorized) streamDenied = true
                null
            }
            OnvifProfile(
                token = token,
                name = p.child("Name")?.text?.trim(),
                encoding = encoder?.textOf("Encoding"),
                width = encoder?.child("Resolution")?.textOf("Width")?.toIntOrNull(),
                height = encoder?.child("Resolution")?.textOf("Height")?.toIntOrNull(),
                stream = stream,
            )
        }
    }

    internal fun streamUri(media: HttpUrl, token: String, credentials: Credentials?): OnvifStream? {
        val body = "<StreamSetup><Stream xmlns=\"$SCHEMA_NS\">RTP-Unicast</Stream><Transport xmlns=\"$SCHEMA_NS\"><Protocol>RTSP</Protocol></Transport></StreamSetup>" +
            "<ProfileToken>${MiniXml.escape(token)}</ProfileToken>"
        val r = call(media, MEDIA_NS, "GetStreamUri", body, credentials)
        return r.textOf("Uri")?.let { parseStream(it, host) }
    }

    /** Llamada SOAP 1.2. Con credenciales añade WS-Security y, si el servidor la pide, HTTP Digest. */
    internal fun call(url: HttpUrl, namespace: String, action: String, inner: String, credentials: Credentials?): XmlElement {
        require(action in READ_ACTIONS) { "Acción no permitida: $action" }
        val envelope = envelope(namespace, action, inner, credentials?.let { security(it) })
        val headers = mapOf("Content-Type" to "application/soap+xml; charset=utf-8; action=\"$namespace/$action\"")
        var response = http.post(url, envelope, headers)
        if (response.status == HTTP_UNAUTHORIZED && credentials != null) {
            val challenges = response.headers["www-authenticate"].orEmpty()
            val cnonce = ByteArray(CNONCE_BYTES).also(random::nextBytes).joinToString("") { "%02x".format(it) }
            Authorization.build(challenges, "POST", url.path, credentials, cnonce)?.let { auth ->
                response = http.post(url, envelope(namespace, action, inner, security(credentials)), headers + ("Authorization" to auth))
            }
        }
        return parseResponse(response, action)
    }

    private fun envelope(namespace: String, action: String, inner: String, security: String?): ByteArray = buildString {
        append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
        append("<s:Envelope xmlns:s=\"$SOAP12_NS\">")
        if (security != null) append("<s:Header>$security</s:Header>")
        append("<s:Body><$action xmlns=\"$namespace\">$inner</$action></s:Body></s:Envelope>")
    }.toByteArray(Charsets.UTF_8)

    /** Cabecera WS-Security `UsernameToken` con `PasswordDigest` = Base64(SHA-1(nonce + created + contraseña)). */
    internal fun security(credentials: Credentials): String {
        val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
        val created = now().plusSeconds(clockOffsetSeconds).truncatedTo(ChronoUnit.SECONDS).toString()
        val digest = passwordDigest(nonce, created, credentials.password)
        return "<Security s:mustUnderstand=\"1\" xmlns=\"$WSSE_NS\"><UsernameToken>" +
            "<Username>${MiniXml.escape(credentials.user)}</Username>" +
            "<Password Type=\"$PASSWORD_DIGEST\">$digest</Password>" +
            "<Nonce EncodingType=\"$BASE64_BINARY\">${Base64.getEncoder().encodeToString(nonce)}</Nonce>" +
            "<Created xmlns=\"$WSU_NS\">$created</Created></UsernameToken></Security>"
    }

    companion object {
        const val WS_DISCOVERY_PORT = 3702
        const val WS_DISCOVERY_GROUP = "239.255.255.250"
        const val DEVICE_PATH = "/onvif/device_service"
        private val FALLBACK_PORTS = listOf(80, 8000, 8080, 2020, 8899)
        private const val DISCOVERY_WINDOW_MS = 2000
        private const val MAX_CANDIDATES = 8
        private const val MAX_PROFILES = 8
        private const val MAX_SCOPES = 32
        private const val NONCE_BYTES = 16
        private const val CNONCE_BYTES = 8
        private const val HTTP_OK = 200
        private const val HTTP_UNAUTHORIZED = 401
        private const val RTSP_PORT = 554
        private val WHITESPACE = Regex("\\s+")

        private const val SOAP12_NS = "http://www.w3.org/2003/05/soap-envelope"
        const val DEVICE_NS = "http://www.onvif.org/ver10/device/wsdl"
        const val MEDIA_NS = "http://www.onvif.org/ver10/media/wsdl"
        private const val SCHEMA_NS = "http://www.onvif.org/ver10/schema"
        private const val WSSE_NS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
        private const val WSU_NS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
        private const val PASSWORD_DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
        private const val BASE64_BINARY = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"

        private val READ_ACTIONS = setOf("GetSystemDateAndTime", "GetDeviceInformation", "GetCapabilities", "GetProfiles", "GetStreamUri")

        fun passwordDigest(nonce: ByteArray, created: String, password: String): String {
            val sha1 = MessageDigest.getInstance("SHA-1")
            sha1.update(nonce)
            sha1.update(created.toByteArray(Charsets.UTF_8))
            sha1.update(password.toByteArray(Charsets.UTF_8))
            return Base64.getEncoder().encodeToString(sha1.digest())
        }

        internal fun probeMessage(id: String) =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                "<e:Envelope xmlns:e=\"$SOAP12_NS\" xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " +
                "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">" +
                "<e:Header><w:MessageID>uuid:$id</w:MessageID><w:To e:mustUnderstand=\"true\">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>" +
                "<w:Action e:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>" +
                "<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"

        internal fun parseResponse(response: HttpResponse, action: String): XmlElement {
            val xml = runCatching { MiniXml.parse(response.text) }.getOrNull()
            val fault = xml?.find("Fault")
            if (response.status != HTTP_OK || fault != null) {
                val subcode = fault?.find("Subcode")?.textOf("Value") ?: fault?.find("Code")?.textOf("Value") ?: fault?.textOf("faultcode")
                val reason = fault?.find("Reason")?.textOf("Text") ?: fault?.textOf("faultstring")
                throw OnvifFaultException(response.status, subcode, reason)
            }
            if (xml == null) throw ProtocolException("Respuesta ONVIF que no es XML")
            return xml.find("${action}Response") ?: throw ProtocolException("Respuesta sin ${action}Response")
        }

        internal fun parseSkew(response: XmlElement, now: Instant): Long? {
            val utc = response.find("UTCDateTime") ?: return null
            val date = utc.child("Date") ?: return null
            val time = utc.child("Time") ?: return null
            return try {
                val device = LocalDateTime.of(
                    date.textOf("Year")!!.toInt(), date.textOf("Month")!!.toInt(), date.textOf("Day")!!.toInt(),
                    time.textOf("Hour")!!.toInt(), time.textOf("Minute")!!.toInt(), time.textOf("Second")!!.toInt(),
                ).toInstant(ZoneOffset.UTC)
                device.epochSecond - now.epochSecond
            } catch (_: RuntimeException) {
                null
            }
        }

        /** `rtsp://otra-ip:554/ruta?x=1` → puerto y ruta en el host auditado, sin credenciales. */
        internal fun parseStream(uri: String, host: Ipv4Address): OnvifStream? = try {
            val u = URI(uri.trim())
            if (!u.scheme.equals("rtsp", ignoreCase = true)) {
                null
            } else {
                val port = if (u.port in 1..65_535) u.port else RTSP_PORT
                val path = (u.rawPath?.ifEmpty { null } ?: "/") + (u.rawQuery?.let { "?$it" } ?: "")
                if (path.any { it.isWhitespace() || it.code < ' '.code }) {
                    null
                } else {
                    OnvifStream(port, path, "rtsp://$host" + (if (port == RTSP_PORT) "" else ":$port") + path)
                }
            }
        } catch (_: URISyntaxException) {
            null
        }
    }
}
