// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.model.discovery.AnnouncedService
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.UpnpInfo
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.discovery.ServiceFingerprint
import com.wgnetaudit.core.model.discovery.TlsInfo
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class InteractiveServicesTest {
    private fun tcp(port: Int, hint: String? = null, fp: ServiceFingerprint? = null, state: PortState = PortState.OPEN) =
        PortObservation(port, Protocol.TCP, state, serviceHint = hint, fingerprint = fp)

    private fun one(obs: PortObservation) = InteractiveServices.forPort(LAN_HOST, obs).single()

    private val tls = TlsInfo("TLS 1.2", false, emptyList(), null)

    @Test
    fun `http y https abren el navegador con la url correcta`() {
        assertEquals("http://192.168.1.10/", one(tcp(80, "http", ServiceFingerprint("http"))).webUrl)
        assertEquals("https://192.168.1.10/", one(tcp(443, "https", ServiceFingerprint("https", tls = tls))).webUrl)
        assertEquals("https://192.168.1.10:8443/", one(tcp(8443, "https-alt")).webUrl)
        assertEquals("http://192.168.1.10:8080/", one(tcp(8080, "http-proxy")).webUrl)
        assertEquals("http://192.168.1.10:8123/", one(tcp(8123, "home-assistant")).webUrl)
        // TLS detectado aunque el nombre sea http.
        assertEquals("https://192.168.1.10:8080/", one(tcp(8080, "http", ServiceFingerprint("http/tls", tls = tls))).webUrl)
    }

    @Test
    fun `ftp, rtsp y snmp abren su cliente`() {
        assertEquals(InteractionKind.FTP, one(tcp(21, "ftp")).kind)
        assertEquals(InteractionKind.RTSP, one(tcp(554, "rtsp")).kind)
        assertEquals(InteractionKind.RTSP, one(tcp(8554, "rtsp-alt")).kind)
        val snmp = PortObservation(161, Protocol.UDP, PortState.OPEN, serviceHint = "snmp", detail = "Linux")
        assertEquals(InteractionKind.SNMP, one(snmp).kind)
    }

    @Test
    fun `la identificacion manda sobre el catalogo y lo cerrado no se ofrece`() {
        assertEquals(InteractionKind.SSH, one(tcp(80, "http", ServiceFingerprint("ssh"))).kind)
        assertTrue(InteractiveServices.forPort(LAN_HOST, tcp(80, "http", state = PortState.FILTERED)).isEmpty())
        // FTPS implícito no está soportado.
        assertTrue(InteractiveServices.forPort(LAN_HOST, tcp(990, "ftp", ServiceFingerprint("ftp/tls", tls = tls))).isEmpty())
        val ntp = PortObservation(123, Protocol.UDP, PortState.OPEN, serviceHint = "ntp")
        assertTrue(InteractiveServices.forPort(LAN_HOST, ntp).isEmpty())
    }

    @Test
    fun `telnet y ssh abren el terminal`() {
        assertEquals(InteractionKind.TELNET, one(tcp(23, "telnet")).kind)
        assertEquals(InteractionKind.TELNET, one(tcp(2323, "telnet-alt")).kind)
        assertEquals(InteractionKind.TELNET, one(tcp(2323)).kind)
        assertEquals(InteractionKind.TELNET, one(tcp(9999, "x", ServiceFingerprint("telnet"))).kind)
        assertEquals(InteractionKind.SSH, one(tcp(22, "ssh")).kind)
        assertEquals(InteractionKind.SSH, one(tcp(2222)).kind)
        assertTrue(InteractiveServices.forPort(LAN_HOST, tcp(22, "ssh", state = PortState.CLOSED)).isEmpty())
    }

    @Test
    fun `mqtt sin tls abre el cliente de escucha`() {
        assertEquals(InteractionKind.MQTT, one(tcp(1883, "mqtt")).kind)
        assertTrue(InteractiveServices.forPort(LAN_HOST, tcp(8883, "mqtt-tls")).isEmpty())
        assertTrue(InteractiveServices.forPort(LAN_HOST, tcp(8883, "mqtt", ServiceFingerprint("mqtt/tls", tls = tls))).isEmpty())
    }

    @Test
    fun `acciones de dispositivo para routers y camaras`() {
        val router = Host(LAN_HOST, isGateway = true)
        assertEquals(listOf(InteractionKind.UPNP_IGD), InteractiveServices.forDevice(router).map { it.kind })
        val igd = Host(LAN_HOST, upnp = UpnpInfo(null, null, null, null, "urn:schemas-upnp-org:device:InternetGatewayDevice:1", null, null))
        assertEquals(1900, InteractiveServices.forDevice(igd).single().port)

        val cam = Host(LAN_HOST, ports = listOf(tcp(554, "rtsp"), tcp(8000, "http")))
        val onvif = InteractiveServices.forDevice(cam).single()
        assertEquals(InteractionKind.ONVIF, onvif.kind)
        assertEquals(8000, onvif.port)
        assertEquals(80, InteractiveServices.forDevice(Host(LAN_HOST, deviceType = DeviceType.CAMERA)).single().port)
        assertTrue(InteractiveServices.forDevice(Host(LAN_HOST, services = listOf(AnnouncedService("_onvif._tcp", null, null)))).any { it.kind == InteractionKind.ONVIF })
        assertTrue(InteractiveServices.forDevice(Host(LAN_HOST, ports = listOf(tcp(80, "http")))).isEmpty())
        assertEquals(3, InteractiveServices.forHost(cam).size)
    }
}
