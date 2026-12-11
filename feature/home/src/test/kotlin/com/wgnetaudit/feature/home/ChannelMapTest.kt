// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import com.wgnetaudit.core.model.audit.AccessPoint
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Mapa de canales (FR-WIFI-08). */
class ChannelMapTest {
    private fun ap(bssid: String, freq: Int, level: Int, ssid: String = bssid) = AccessPoint(ssid, bssid, "[WPA2-PSK-CCMP][ESS]", freq, level)

    @Test
    fun `canales a partir de la frecuencia`() {
        assertEquals(1, ChannelMap.channelOf(2412))
        assertEquals(13, ChannelMap.channelOf(2472))
        assertEquals(14, ChannelMap.channelOf(2484))
        assertEquals(36, ChannelMap.channelOf(5180))
        assertEquals(165, ChannelMap.channelOf(5825))
        assertNull(ChannelMap.channelOf(5955)) // 6 GHz
        assertEquals(1.0, ChannelMap.weight(-20), 0.0)
        assertEquals(0.1, ChannelMap.weight(-110), 0.0)
    }

    @Test
    fun `recomienda el canal libre sin contar la red propia`() {
        val aps = listOf(
            ap("own", 2437, -40, "Casa"), // canal 6: la red conectada
            ap("v7", 2437, -40), // un vecino fuerte también en el 6
            ap("v1", 2412, -45), ap("v2", 2417, -60), // 1 y 2: el lado bajo está ocupado
            ap("v3", 2462, -85), // 11, flojo
            ap("v4", 5180, -50), ap("v5", 5180, -55), ap("v6", 5260, -50), // 36 x2 y 52 (DFS)
        )
        val report = ChannelMap.build(aps, ownBssids = setOf("OWN"), currentFrequencyMhz = 2437)
        assertEquals(6, report.band24.current)
        assertEquals(11, report.band24.recommended)
        val ch6 = report.band24.channels.first { it.channel == 6 }
        assertEquals(1, ch6.networks) // la red propia no cuenta, el vecino sí
        assertFalse(report.band24.keepCurrent)
        assertEquals(40, report.band5.recommended)
        assertNull(report.band5.current)
        assertTrue(report.band5.channels.any { it.channel == 52 && it.networks == 1 })
        assertFalse(report.isEmpty)
    }

    @Test
    fun `mantener el canal si la mejora es pequena`() {
        val keep = BandChannels(listOf(ChannelLoad(1, 0.5, 1), ChannelLoad(6, 0.4, 1), ChannelLoad(11, 0.45, 1)), current = 1, recommended = 6)
        assertTrue(keep.keepCurrent)
        val move = keep.copy(channels = listOf(ChannelLoad(1, 1.5, 3), ChannelLoad(6, 0.2, 0), ChannelLoad(11, 0.9, 1)))
        assertFalse(move.keepCurrent)
        assertTrue(ChannelMap.build(emptyList(), emptySet(), null).isEmpty)
    }
}
