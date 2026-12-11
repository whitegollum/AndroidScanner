// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.network.LinkInfo
import com.wgnetaudit.core.model.network.NetworkState
import com.wgnetaudit.core.model.network.ScanEligibilityPolicy
import com.wgnetaudit.core.model.network.WifiDetails
import com.wgnetaudit.core.model.network.WifiDetailsAvailability
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.model.network.WifiStandard
import com.wgnetaudit.core.ui.theme.WgTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class HomeScreenA11yTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `inicio con wifi, auditar, ajustes y etiquetas`() {
        val ip = Ipv4Address.parse("192.168.1.34")
        val network = NetworkState.Wifi(
            LinkInfo("wlan0", ip, Ipv4Cidr.of(ip, 24), Ipv4Address.parse("192.168.1.1"), listOf("192.168.1.1"), emptyList(), false),
            WifiDetails("Casa", "aa:bb:cc:dd:ee:ff", 5180, -50, 866, WifiStandard.WIFI_5, WifiSecurity.WPA2_PSK),
            WifiDetailsAvailability.AVAILABLE,
        )
        var audited = false
        var settings = false
        rule.setContent {
            WgTheme(dynamicColor = false) {
                HomeScreen(
                    HomeUiState.Ready(network, ScanEligibilityPolicy.evaluate(network), hasHistory = true, historyKey = "k"),
                    HomeActions(onAudit = { audited = true }, onOpenSettings = { settings = true }),
                )
            }
        }
        rule.onNodeWithText("Audit my network").performClick()
        rule.onNodeWithContentDescription("Settings").performClick()
        assertTrue(audited && settings)
        val unlabelled = rule.onAllNodes(hasClickAction()).fetchSemanticsNodes().filter {
            it.config.getOrNull(SemanticsProperties.Text).isNullOrEmpty() && it.config.getOrNull(SemanticsProperties.ContentDescription).isNullOrEmpty()
        }
        assertTrue("Sin etiqueta: $unlabelled", unlabelled.isEmpty())
    }
}
