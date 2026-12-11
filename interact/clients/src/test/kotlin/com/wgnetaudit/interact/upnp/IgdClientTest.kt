// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.upnp

import com.wgnetaudit.interact.FakeHttpServer
import com.wgnetaudit.interact.FakeResponse
import com.wgnetaudit.interact.FakeUdp
import com.wgnetaudit.interact.LAN_HOST
import com.wgnetaudit.interact.LoopbackSockets
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class IgdClientTest {
    private val description = """
        <?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
            <friendlyName>Router salón</friendlyName>
            <manufacturer>ACME</manufacturer>
            <modelName>R-100</modelName>
            <deviceList><device><deviceList><device>
              <serviceList>
                <service>
                  <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
                  <controlURL>/ctl/PPPConn</controlURL>
                </service>
                <service>
                  <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                  <controlURL>ctl/IPConn</controlURL>
                </service>
              </serviceList>
            </device></deviceList></device></deviceList>
          </device>
        </root>
    """.trimIndent()

    private val mappings = listOf(
        Triple(8080, "192.168.1.30", "Camara") to 0L,
        Triple(51413, "192.168.1.40", "Transmission") to 3600L,
    )

    private fun soap(action: String, inner: String) = FakeResponse(
        body = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>" +
            "<u:${action}Response xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">$inner</u:${action}Response></s:Body></s:Envelope>",
    )

    private fun fault(code: Int) = FakeResponse(
        status = 500,
        body = "<s:Envelope xmlns:s=\"x\"><s:Body><s:Fault><detail><UPnPError><errorCode>$code</errorCode>" +
            "<errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>",
    )

    @Test
    fun `lee ip externa, estado y redirecciones sin modificar nada`() {
        FakeHttpServer { req ->
            when {
                req.path == "/rootDesc.xml" -> FakeResponse(body = description)
                req.headers["soapaction"]?.endsWith("#GetExternalIPAddress\"") == true ->
                    soap("GetExternalIPAddress", "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>")
                req.headers["soapaction"]?.endsWith("#GetStatusInfo\"") == true ->
                    soap("GetStatusInfo", "<NewConnectionStatus>Connected</NewConnectionStatus><NewUptime>3600</NewUptime>")
                else -> {
                    val index = Regex("<NewPortMappingIndex>(\\d+)<").find(req.body)!!.groupValues[1].toInt()
                    mappings.getOrNull(index)?.let { (m, lease) ->
                        soap(
                            "GetGenericPortMappingEntry",
                            "<NewRemoteHost></NewRemoteHost><NewExternalPort>${m.first}</NewExternalPort><NewProtocol>TCP</NewProtocol>" +
                                "<NewInternalPort>${m.first}</NewInternalPort><NewInternalClient>${m.second}</NewInternalClient>" +
                                "<NewEnabled>1</NewEnabled><NewPortMappingDescription>${m.third}</NewPortMappingDescription>" +
                                "<NewLeaseDuration>$lease</NewLeaseDuration>",
                        )
                    } ?: fault(713)
                }
            }
        }.use { server ->
            val udp = FakeUdp { port, payload ->
                assertEquals(1900, port)
                assertTrue(payload.startsWith("M-SEARCH * HTTP/1.1"))
                listOf(
                    // Respuesta que apunta a otro equipo: se descarta.
                    "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.99:${server.port}/rootDesc.xml\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10:${server.port}/rootDesc.xml\r\nSERVER: Linux UPnP/1.1 MiniUPnPd/2.3\r\n\r\n",
                )
            }
            val report = IgdClient(LAN_HOST, sockets = LoopbackSockets, udp = udp).inspect()!!
            assertEquals("Router salón", report.device.friendlyName)
            assertEquals("Linux UPnP/1.1 MiniUPnPd/2.3", report.device.server)
            assertEquals("/ctl/IPConn", report.device.connection?.controlUrl?.path)
            assertEquals("203.0.113.7", report.externalIp)
            assertEquals("Connected", report.connectionStatus)
            assertEquals(3600L, report.uptimeSeconds)
            assertEquals(2, report.mappings.size)
            assertTrue(report.mappings[0].permanent && report.mappings[0].sensitive)
            assertFalse(report.mappings[1].permanent || report.mappings[1].sensitive)
            assertFalse(report.truncated)
            assertNull(report.mappingsError)
            assertTrue(server.requests.none { it.body.contains("AddPortMapping") || it.body.contains("DeletePortMapping") })
        }
    }

    @Test
    fun `sin respuesta ssdp no hay igd`() {
        assertNull(IgdClient(LAN_HOST, sockets = LoopbackSockets, udp = FakeUdp { _, _ -> emptyList() }).inspect())
    }

    @Test
    fun `un error al leer la tabla se informa sin perder lo demas`() {
        FakeHttpServer { req ->
            when {
                req.path == "/d.xml" -> FakeResponse(body = description)
                req.headers["soapaction"]?.contains("GetGenericPortMappingEntry") == true -> fault(606)
                else -> fault(401)
            }
        }.use { server ->
            val udp = FakeUdp { _, _ -> listOf("HTTP/1.1 200 OK\r\nLocation: http://192.168.1.10:${server.port}/d.xml\r\n\r\n") }
            val report = IgdClient(LAN_HOST, sockets = LoopbackSockets, udp = udp).inspect()!!
            assertEquals(606, report.mappingsError?.code)
            assertTrue(report.mappings.isEmpty())
            assertNull(report.externalIp)
        }
    }
}
