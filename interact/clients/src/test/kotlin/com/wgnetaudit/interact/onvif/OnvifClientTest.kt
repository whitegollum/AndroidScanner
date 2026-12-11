// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.onvif

import com.wgnetaudit.interact.FakeHttpServer
import com.wgnetaudit.interact.FakeRequest
import com.wgnetaudit.interact.FakeResponse
import com.wgnetaudit.interact.FakeUdp
import com.wgnetaudit.interact.LAN_HOST
import com.wgnetaudit.interact.LoopbackSockets
import com.wgnetaudit.interact.rtsp.Credentials
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64

class OnvifClientTest {
    private val now = Instant.parse("2026-11-16T10:00:00Z")

    private fun ok(action: String, inner: String) = FakeResponse(
        body = "<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\"><env:Body>" +
            "<tds:${action}Response xmlns:tds=\"x\">$inner</tds:${action}Response></env:Body></env:Envelope>",
    )

    private val notAuthorized = FakeResponse(
        status = 400,
        body = "<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\"><env:Body><env:Fault>" +
            "<env:Code><env:Value>env:Sender</env:Value><env:Subcode><env:Value>ter:NotAuthorized</env:Value></env:Subcode></env:Code>" +
            "<env:Reason><env:Text xml:lang=\"en\">Sender not Authorized</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>",
    )

    /** Comprueba el `PasswordDigest` de WS-Security como lo haría la cámara. */
    private fun authorized(req: FakeRequest, password: String): Boolean {
        val digest = Regex("PasswordDigest\">([^<]+)<").find(req.body)?.groupValues?.get(1) ?: return false
        val nonce = Base64.getDecoder().decode(Regex("Base64Binary\">([^<]+)<").find(req.body)!!.groupValues[1])
        val created = Regex("<Created[^>]*>([^<]+)<").find(req.body)!!.groupValues[1]
        val sha1 = MessageDigest.getInstance("SHA-1").digest(nonce + created.toByteArray() + password.toByteArray())
        return digest == Base64.getEncoder().encodeToString(sha1) && req.body.contains("<Username>admin</Username>")
    }

    private fun camera(port: () -> Int) = FakeHttpServer { req ->
        val action = Regex("<s:Body><(\\w+)").find(req.body)!!.groupValues[1]
        when (action) {
            "GetSystemDateAndTime" -> ok(
                action,
                "<tds:SystemDateAndTime><tt:UTCDateTime xmlns:tt=\"y\"><tt:Time><tt:Hour>10</tt:Hour><tt:Minute>2</tt:Minute><tt:Second>0</tt:Second></tt:Time>" +
                    "<tt:Date><tt:Year>2026</tt:Year><tt:Month>11</tt:Month><tt:Day>16</tt:Day></tt:Date></tt:UTCDateTime></tds:SystemDateAndTime>",
            )
            // Información abierta: es lo que la auditoría debe señalar.
            "GetDeviceInformation" -> ok(action, "<tds:Manufacturer>ACME</tds:Manufacturer><tds:Model>Cam-1</tds:Model><tds:FirmwareVersion>1.2</tds:FirmwareVersion>")
            "GetCapabilities" -> if (!authorized(req, "secreto")) notAuthorized else ok(
                action,
                // La cámara anuncia otra IP (NAT): se reescribe al host auditado.
                "<tds:Capabilities><tt:Media xmlns:tt=\"y\"><tt:XAddr>http://10.0.0.5:${port()}/onvif/media</tt:XAddr></tt:Media></tds:Capabilities>",
            )
            "GetProfiles" -> if (req.path != "/onvif/media" || !authorized(req, "secreto")) notAuthorized else ok(
                action,
                "<trt:Profiles xmlns:trt=\"z\" token=\"main\"><tt:Name xmlns:tt=\"y\">MainStream</tt:Name><tt:VideoEncoderConfiguration xmlns:tt=\"y\">" +
                    "<tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles>",
            )
            "GetStreamUri" -> if (!authorized(req, "secreto") || !req.body.contains("<ProfileToken>main</ProfileToken>")) notAuthorized else ok(
                action,
                "<trt:MediaUri xmlns:trt=\"z\"><tt:Uri xmlns:tt=\"y\">rtsp://10.0.0.5:554/Streaming/Channels/101?transportmode=unicast</tt:Uri></trt:MediaUri>",
            )
            else -> FakeResponse(404)
        }
    }

    private fun client(port: Int, udp: FakeUdp) =
        OnvifClient(LAN_HOST, port, sockets = LoopbackSockets, udp = udp, now = { now }, fallbackPorts = emptyList())

    @Test
    fun `descubre la camara, detecta informacion abierta y obtiene la url rtsp con credenciales`() {
        var port = 0
        camera { port }.use { server ->
            port = server.port
            val udp = FakeUdp { p, payload ->
                assertEquals(3702, p)
                assertTrue(payload.contains("NetworkVideoTransmitter"))
                listOf(
                    "<e:Envelope xmlns:e=\"a\" xmlns:d=\"b\"><e:Body><d:ProbeMatches><d:ProbeMatch>" +
                        "<d:XAddrs>http://10.0.0.5:$port/onvif/device_service</d:XAddrs>" +
                        "<d:Scopes>onvif://www.onvif.org/name/Camara%20Jardin onvif://www.onvif.org/hardware/C1</d:Scopes>" +
                        "</d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>",
                )
            }
            val anonymous = client(1, udp).inspect(null)
            assertTrue(anonymous.discovered)
            assertEquals(port, anonymous.endpoint.port)
            assertEquals(LAN_HOST, anonymous.endpoint.host)
            assertEquals("Camara Jardin", anonymous.scope("name"))
            assertEquals(120L, anonymous.clockSkewSeconds)
            assertTrue(anonymous.infoWithoutCredentials)
            assertEquals("ACME", anonymous.info?.manufacturer)
            assertTrue(anonymous.authRequired)
            assertTrue(anonymous.profiles.isEmpty())

            val full = client(1, udp).inspect(Credentials("admin", "secreto"))
            assertFalse(full.authRequired)
            val profile = full.profiles.single()
            assertEquals("MainStream", profile.name)
            assertEquals(1920, profile.width)
            assertEquals(554, profile.stream?.port)
            assertEquals("/Streaming/Channels/101?transportmode=unicast", profile.stream?.path)
            assertEquals("rtsp://192.168.1.10/Streaming/Channels/101?transportmode=unicast", profile.stream?.display)
            // El reloj de la cámara (2 min adelantado) se usa en el Created de WS-Security.
            assertTrue(server.requests.any { it.body.contains("<Created xmlns=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\">2026-11-16T10:02:00Z") })
        }
    }

    @Test
    fun `sin servicio onvif`() {
        FakeHttpServer { FakeResponse(404, "no") }.use { server ->
            assertThrows<OnvifNotFoundException> { client(server.port, FakeUdp { _, _ -> emptyList() }).inspect(null) }
        }
    }

    @Test
    fun `urls rtsp`() {
        assertEquals(OnvifStream(8554, "/live", "rtsp://192.168.1.10:8554/live"), OnvifClient.parseStream("rtsp://u:p@1.2.3.4:8554/live", LAN_HOST))
        assertEquals("/", OnvifClient.parseStream("rtsp://1.2.3.4", LAN_HOST)?.path)
        assertNull(OnvifClient.parseStream("http://1.2.3.4/x", LAN_HOST))
        assertNull(OnvifClient.parseStream("rtsp://[bad", LAN_HOST))
    }
}
