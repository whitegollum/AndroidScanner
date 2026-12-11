// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.junit4.ComposeContentTestRule
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.audit.Assessment
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.audit.Grade
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.DeviceChecks
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.core.model.discovery.UpnpMappingObservation
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.PortState
import com.wgnetaudit.core.model.discovery.Protocol
import com.wgnetaudit.core.model.discovery.ServiceFingerprint
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.feature.scan.findings.FindingDetailScreen
import com.wgnetaudit.feature.scan.findings.FindingDetailUiState
import com.wgnetaudit.feature.scan.findings.FindingsScreen
import com.wgnetaudit.feature.scan.findings.FindingsUiState
import com.wgnetaudit.intel.rules.RuleIds
import com.wgnetaudit.scan.engine.DiscoveryPhase
import com.wgnetaudit.scan.engine.ScanRequest
import com.wgnetaudit.scan.engine.ScanState
import com.wgnetaudit.scan.engine.ScanStatus
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Todo elemento pulsable debe tener texto o descripción para TalkBack (FR-UX-02). */
fun ComposeContentTestRule.assertClickablesLabelled() {
    val unlabelled = onAllNodes(hasClickAction()).fetchSemanticsNodes().filter { node ->
        node.config.getOrNull(SemanticsProperties.Text).isNullOrEmpty() &&
            node.config.getOrNull(SemanticsProperties.ContentDescription).isNullOrEmpty()
    }
    assertTrue("Elementos pulsables sin etiqueta: ${unlabelled.map { it.config }}", unlabelled.isEmpty())
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ScreensA11yTest {
    @get:Rule
    val rule = createComposeRule()

    private val gw = Ipv4Address.parse("192.168.1.1")
    private val router = Host(
        gw, methods = setOf(DiscoveryMethod.ICMP), isGateway = true,
        ports = listOf(PortObservation(22, Protocol.TCP, PortState.OPEN, fingerprint = ServiceFingerprint("ssh", "Dropbear SSH", "2019.78"))),
    )
    private val telnet = Finding("svc_telnet|gateway|23/tcp", RuleIds.SVC_TELNET, FindingSeverity.HIGH, Confidence.HIGH, hostIp = gw, port = 23, protocol = Protocol.TCP)
    private val assessment = Assessment(listOf(telnet), 80, Grade.B)

    @Test
    fun `pantalla de escaneo terminado`() {
        val state = ScanState(
            status = ScanStatus.COMPLETED,
            request = ScanRequest(Ipv4Cidr.parse("192.168.1.0/24"), Ipv4Address.parse("192.168.1.34"), gw, emptyList()),
            phase = DiscoveryPhase.VULNERABILITIES,
            progress = 1f,
            hosts = listOf(router),
            durationMillis = 30_000,
        )
        var opened = false
        rule.setContent { WgTheme(dynamicColor = false) { ScanScreen(state, {}, {}, {}, {}, assessment, { opened = true }) } }
        rule.onNodeWithContentDescription("Network grade B, score: 80/100").assertExists()
        rule.onNodeWithText("See 1 finding").performClick()
        assertTrue(opened)
        rule.assertClickablesLabelled()
    }

    @Test
    fun `lista y detalle de hallazgos`() {
        rule.setContent { WgTheme(dynamicColor = false) { FindingsScreen(FindingsUiState(assessment, listOf(router)), {}, {}) } }
        rule.onNodeWithText("Telnet is open").assertExists()
        rule.assertClickablesLabelled()
    }

    @Test
    fun `detalle con explicacion y solucion`() {
        rule.setContent { WgTheme(dynamicColor = false) { FindingDetailScreen(FindingDetailUiState(telnet, router), {}, {}, {}) } }
        rule.onNodeWithText("How to fix it").assertExists()
        rule.onNode(hasScrollAction()).performScrollToNode(hasText("Accept this risk"))
        rule.onNodeWithText("Accept this risk").assertExists()
        rule.assertClickablesLabelled()
    }

    @Test
    fun `detalle del dispositivo con comprobaciones de configuracion`() {
        val host = router.copy(
            portSummary = com.wgnetaudit.core.model.discovery.PortSummary(tcpScanned = 100),
            checks = DeviceChecks(upnpMappings = listOf(UpnpMappingObservation("TCP", 3389, "192.168.1.30", 3389, "RDP", sensitive = true))),
        )
        rule.setContent { WgTheme(dynamicColor = false) { HostDetailScreen(host, {}) } }
        rule.onNode(hasScrollAction()).performScrollToNode(hasText("Configuration checks"))
        rule.onNodeWithText("Active: 1 · Sensitive: 1").assertExists()
        rule.assertClickablesLabelled()
    }

    @Test
    fun `hallazgo de upnp con sus textos`() {
        val f = Finding("upnp_port_exposed|gateway|3389/tcp", RuleIds.UPNP_PORT_EXPOSED, FindingSeverity.HIGH, Confidence.HIGH, gw, 3389, Protocol.TCP, args = listOf("TCP 3389", "192.168.1.30:3389", "RDP"))
        rule.setContent { WgTheme(dynamicColor = false) { FindingDetailScreen(FindingDetailUiState(f, router), {}, {}, {}) } }
        rule.onNodeWithText("UPnP opened TCP 3389 to the Internet").assertExists()
    }
}
