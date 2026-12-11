// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class WifiInfoMapperTest {
    @Test
    fun `quita las comillas del ssid`() {
        assertEquals("MiCasa", WifiInfoMapper.cleanSsid("\"MiCasa\""))
    }

    @Test
    fun `ssid oculto por el sistema es nulo`() {
        assertNull(WifiInfoMapper.cleanSsid("<unknown ssid>"))
        assertNull(WifiInfoMapper.cleanSsid(null))
        assertNull(WifiInfoMapper.cleanSsid(""))
    }

    @Test
    fun `ssid sin comillas (hex) se mantiene`() {
        assertEquals("4d69", WifiInfoMapper.cleanSsid("4d69"))
    }
}
