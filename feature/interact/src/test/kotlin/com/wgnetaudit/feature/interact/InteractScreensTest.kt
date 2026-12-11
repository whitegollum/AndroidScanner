// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.runtime.Composable
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.interact.ftp.FtpEntry
import com.wgnetaudit.interact.iot.DeviceInfoReport
import com.wgnetaudit.interact.iot.EsphomeInfo
import com.wgnetaudit.interact.mdns.MdnsReport
import com.wgnetaudit.interact.mdns.MdnsService
import com.wgnetaudit.interact.netbios.NetbiosName
import com.wgnetaudit.interact.netbios.NetbiosReport
import com.wgnetaudit.interact.netbios.NetbiosRole
import com.wgnetaudit.interact.net.HttpUrl
import com.wgnetaudit.interact.onvif.OnvifDeviceInfo
import com.wgnetaudit.interact.onvif.OnvifProfile
import com.wgnetaudit.interact.onvif.OnvifReport
import com.wgnetaudit.interact.onvif.OnvifStream
import com.wgnetaudit.interact.upnp.IgdDevice
import com.wgnetaudit.interact.upnp.IgdReport
import com.wgnetaudit.interact.upnp.PortMapping
import com.wgnetaudit.interact.upnp.UpnpService
import com.wgnetaudit.interact.rtsp.RtspPathResult
import com.wgnetaudit.interact.rtsp.SdpSession
import com.wgnetaudit.interact.rtsp.SdpTrack
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class InteractScreensTest {
    @get:Rule
    val rule = createComposeRule()

    private val target = Target(Ipv4Address.parse("192.168.1.20"), 21)

    private fun show(content: @Composable () -> Unit) = rule.setContent { WgTheme(dynamicColor = false) { content() } }

    private fun scrollTo(matcher: SemanticsMatcher) {
        rule.onNode(hasScrollAction()).performScrollToNode(matcher)
    }

    private fun assertClickablesLabelled() {
        val unlabelled = rule.onAllNodes(hasClickAction()).fetchSemanticsNodes().filter {
            it.config.getOrNull(SemanticsProperties.Text).isNullOrEmpty() && it.config.getOrNull(SemanticsProperties.ContentDescription).isNullOrEmpty()
        }
        assertTrue("Sin etiqueta: $unlabelled", unlabelled.isEmpty())
    }

    @Test
    fun `ftp sin conectar avisa del texto en claro y conecta como anonimo`() {
        var login: Pair<String, String>? = null
        show { FtpScreen(target, FtpUiState(), FtpActions(onConnect = { u, p -> login = u to p })) }
        rule.onNodeWithText("FTP is not encrypted").assertExists()
        rule.onNodeWithText("Connect").performClick()
        assertEquals("anonymous" to "", login)
        assertClickablesLabelled()
    }

    @Test
    fun `ftp conectado lista carpetas y descarga ficheros`() {
        var opened: FtpEntry? = null
        var downloaded: FtpEntry? = null
        val dir = FtpEntry("pub", FtpEntry.Type.DIRECTORY)
        val file = FtpEntry("leeme.txt", FtpEntry.Type.FILE, 1200)
        val state = FtpUiState(connected = true, banner = "vsFTPd 3.0.3", system = "UNIX", path = "/srv", entries = listOf(dir, file))
        show { FtpScreen(target, state, FtpActions(onOpen = { opened = it }, onDownload = { downloaded = it })) }
        rule.onNodeWithText("pub").performClick()
        rule.onNodeWithContentDescription("Download leeme.txt").performClick()
        assertEquals(dir, opened)
        assertEquals(file, downloaded)
        assertClickablesLabelled()
    }

    @Test
    fun `rtsp muestra la respuesta, avisa si no hay contrasena y lista rutas`() {
        val sdp = SdpSession("Cam", null, listOf(SdpTrack("video", "H264", 90000)))
        val state = RtspUiState(
            description = RtspDescription("/live", "Hipcam", listOf("OPTIONS", "DESCRIBE"), 200, "OK", null, sdp),
            probe = listOf(RtspPathResult("/live", 200, sdp), RtspPathResult("/11", 401)),
        )
        var played: String? = null
        show { RtspScreen(target.copy(port = 554), state, RtspActions(onPlay = { p, _, _ -> played = p })) }
        scrollTo(hasText("The video is open without a password"))
        rule.onNodeWithText("The video is open without a password").assertExists()
        scrollTo(hasContentDescription("Watch /11"))
        rule.onNodeWithContentDescription("Watch /11").performClick()
        assertEquals("/11", played)
        assertClickablesLabelled()
    }

    @Test
    fun `snmp lee el sistema y recorre`() {
        var walked: String? = null
        val state = SnmpUiState(
            system = listOf(SnmpRow("sysDescr.0", "1.3.6.1.2.1.1.1.0", "Linux")),
            walk = SnmpWalk("1.3.6.1.2.1.2.2.1.2", listOf(SnmpRow("ifDescr.1", "1.3.6.1.2.1.2.2.1.2.1", "eth0")), truncated = false),
        )
        show { SnmpScreen(target.copy(port = 161), state, SnmpActions(onWalk = { _, _, oid -> walked = oid })) }
        rule.onNodeWithText("Linux").assertExists()
        scrollTo(hasText("Interfaces"))
        rule.onNodeWithText("Interfaces").performClick()
        scrollTo(hasText("Browse"))
        rule.onNodeWithText("Browse").performClick()
        assertEquals("1.3.6.1.2.1.2.2.1.2", walked)
        assertClickablesLabelled()
    }

    @Test
    fun `igd avisa de upnp activo y marca las redirecciones delicadas`() {
        val loc = HttpUrl(target.host, 5000, "/rootDesc.xml")
        val device = IgdDevice(loc, "Router", "ACME", "R-100", null, null, listOf(UpnpService("urn:schemas-upnp-org:service:WANIPConnection:1", loc)))
        val report = IgdReport(device, "203.0.113.7", "Connected", 3725, listOf(PortMapping(null, 3389, "TCP", 3389, "192.168.1.30", true, "RDP", 0)), false)
        var refreshed = false
        show { IgdScreen(target.copy(port = 1900), IgdUiState(report = report), IgdActions(onRefresh = { refreshed = true })) }
        rule.onNodeWithText("UPnP IGD is on").assertExists()
        scrollTo(hasText("TCP 3389 → 192.168.1.30:3389"))
        rule.onNodeWithText("RDP · permanent").assertExists()
        scrollTo(hasText("Query again"))
        rule.onNodeWithText("Query again").performClick()
        assertTrue(refreshed)
        assertClickablesLabelled()
    }

    @Test
    fun `mqtt avisa del acceso anonimo y muestra el valor de un tema`() {
        val topic = MqttTopic("casa/salon/temp", "21.5", binary = false, size = 4, count = 3, retained = true)
        val state = MqttUiState(listening = true, anonymous = true, topics = listOf(topic), messages = 3)
        var stopped = false
        show { MqttScreen(target.copy(port = 1883), state, MqttActions(onStop = { stopped = true })) }
        rule.onNodeWithText("The broker accepts connections without a user").assertExists()
        scrollTo(hasText("Stop"))
        rule.onNodeWithText("Stop").performClick()
        assertTrue(stopped)
        scrollTo(hasText("casa/salon/temp"))
        rule.onNodeWithText("casa/salon/temp").performClick()
        rule.onNodeWithText("Close").assertExists()
        assertClickablesLabelled()
    }

    @Test
    fun `onvif avisa de informacion abierta y abre el video del perfil`() {
        val stream = OnvifStream(554, "/Streaming/Channels/101", "rtsp://192.168.1.20/Streaming/Channels/101")
        val report = OnvifReport(
            endpoint = HttpUrl(target.host, 80, "/onvif/device_service"),
            discovered = true,
            scopes = listOf("onvif://www.onvif.org/name/Jardin"),
            clockSkewSeconds = 600,
            info = OnvifDeviceInfo("ACME", "Cam-1", "1.2", "SN1", null),
            infoWithoutCredentials = true,
            authRequired = false,
            profiles = listOf(OnvifProfile("main", "MainStream", "H264", 1920, 1080, stream)),
        )
        var watched: OnvifStream? = null
        show { OnvifScreen(target.copy(port = 80), OnvifUiState(report = report), OnvifActions(onWatch = { watched = it })) }
        scrollTo(hasText("The camera answers without a password"))
        rule.onNodeWithText("The camera answers without a password").assertExists()
        scrollTo(hasText("Watch in the app"))
        rule.onNodeWithText("Watch in the app").performClick()
        assertEquals(stream, watched)
        assertClickablesLabelled()
    }

    @Test
    fun `netbios avisa del usuario con sesion y lista los nombres`() {
        val report = NetbiosReport(
            listOf(
                NetbiosName("PC-SALON", 0x00, false, true, NetbiosRole.WORKSTATION),
                NetbiosName("ANA", 0x03, false, true, NetbiosRole.MESSENGER),
            ),
            "00:11:22:33:44:55",
        )
        show { NetbiosScreen(target.copy(port = 137), QueryState(result = report)) }
        rule.onNodeWithText("The device announces who is signed in").assertExists()
        scrollTo(hasText("ANA <03>"))
        rule.onNodeWithText("ANA <03>").assertExists()
        assertClickablesLabelled()
    }

    @Test
    fun `mdns muestra los registros txt`() {
        val report = MdnsReport(listOf(MdnsService("_esphomelib._tcp", "Luz1", 6053, "luz1.local", listOf("version=2024.6.1"), emptyList())), emptyList(), true)
        show { MdnsScreen(target.copy(port = 5353), QueryState(result = report)) }
        scrollTo(hasText("version=2024.6.1"))
        rule.onNodeWithText("version=2024.6.1").assertExists()
        assertClickablesLabelled()
    }

    @Test
    fun `shelly sin contrasena y esphome sin cifrar avisan`() {
        val shelly = DeviceInfoReport("http://192.168.1.20/shelly", listOf("model" to "SNSW-001X16EU"), listOf("auth_en" to "false"), authDisabled = true)
        show { ShellyScreen(target.copy(port = 80), QueryState(result = shelly)) }
        rule.onNodeWithText("The device has no password").assertExists()
        assertClickablesLabelled()
    }

    @Test
    fun `esphome distingue api cifrada y sin cifrar`() {
        var refreshed = false
        show { EsphomeScreen(target.copy(port = 6053), QueryState(result = EsphomeInfo(encrypted = false, name = "luz1", esphomeVersion = "2024.6.1")), onRefresh = { refreshed = true }) }
        rule.onNodeWithText("The API is not encrypted").assertExists()
        scrollTo(hasText("2024.6.1"))
        scrollTo(hasText("Query again"))
        rule.onNodeWithText("Query again").performClick()
        assertTrue(refreshed)
        assertClickablesLabelled()
    }
}
