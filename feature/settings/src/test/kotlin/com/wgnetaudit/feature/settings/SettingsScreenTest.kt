// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.settings

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.wgnetaudit.core.model.settings.ScanSettings
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.scan.discovery.TimingProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SettingsScreenTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `snmp se desactiva tocando toda la fila y todo tiene etiqueta`() {
        var snmp: Boolean? = null
        var profile: TimingProfile? = null
        rule.setContent {
            WgTheme(dynamicColor = false) {
                SettingsScreen(SettingsUiState(ScanSettings()), {}, {}, { profile = it }, { snmp = it }, {}, {})
            }
        }
        rule.onNodeWithText("SNMP \"public\" check").performClick()
        assertEquals(false, snmp)
        rule.onNodeWithText("Gentle").performClick()
        assertEquals(TimingProfile.STEALTH, profile)

        val unlabelled = rule.onAllNodes(hasClickAction()).fetchSemanticsNodes().filter {
            it.config.getOrNull(SemanticsProperties.Text).isNullOrEmpty() && it.config.getOrNull(SemanticsProperties.ContentDescription).isNullOrEmpty()
        }
        assertTrue("Sin etiqueta: $unlabelled", unlabelled.isEmpty())
    }
}
