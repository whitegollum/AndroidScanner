// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.network.ScanSegments
import com.wgnetaudit.core.ui.theme.WgTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SegmentPickerTest {
    @get:Rule
    val rule = createComposeRule()

    private val subnet = Ipv4Cidr.parse("10.0.0.0/16")
    private val self = Ipv4Address.parse("10.0.7.9")

    @Test
    fun `el tramo nunca pasa del maximo ni sale de la subred`() {
        val previous = ScanSegments(4, 7)
        // Se arrastra el final: se mueve el inicio.
        assertEquals(ScanSegments(15, 30), clampSegments(4, 30, previous, 256))
        // Se arrastra el inicio: se mueve el final.
        assertEquals(ScanSegments(0, 15), clampSegments(0, 40, ScanSegments(4, 19), 256))
        assertEquals(ScanSegments(250, 255), clampSegments(250, 300, previous, 256))
        assertEquals(ScanSegments(0, 0), clampSegments(-3, -1, previous, 256))
    }

    @Test
    fun `muestra el rango y ajusta los extremos con los botones`() {
        var selected: ScanSegments? = null
        var saved = false
        val state = SegmentPickerState(subnet, self, ScanSegments(4, 7))
        rule.setContent {
            WgTheme(dynamicColor = false) {
                SegmentPickerScreen(state, onBack = {}, onSelect = { selected = it }, onSave = { saved = true })
            }
        }
        rule.onNodeWithText("Segments selected: 4 · Addresses: 1024").assertExists()
        rule.onNodeWithText("10.0.4.0").assertExists()
        rule.onNodeWithText("10.0.7.255").assertExists()
        rule.onNodeWithContentDescription("Move To up").performClick()
        assertEquals(ScanSegments(4, 8), selected)
        rule.onNodeWithText("Only my segment").performScrollTo().performClick()
        assertEquals(ScanSegments(7, 7), selected)
        rule.onNodeWithText("Save").performScrollTo().performClick()
        assertTrue(saved)
    }
}
