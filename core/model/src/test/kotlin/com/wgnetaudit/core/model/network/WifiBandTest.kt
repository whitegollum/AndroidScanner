// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.network

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class WifiBandTest {
    @Test
    fun `frecuencias a banda`() {
        assertEquals(WifiBand.GHZ_2_4, WifiBand.fromFrequency(2437))
        assertEquals(WifiBand.GHZ_5, WifiBand.fromFrequency(5180))
        assertEquals(WifiBand.GHZ_6, WifiBand.fromFrequency(5955))
        assertEquals(WifiBand.GHZ_60, WifiBand.fromFrequency(60480))
        assertEquals(WifiBand.UNKNOWN, WifiBand.fromFrequency(null))
        assertEquals(WifiBand.UNKNOWN, WifiBand.fromFrequency(900))
    }
}
