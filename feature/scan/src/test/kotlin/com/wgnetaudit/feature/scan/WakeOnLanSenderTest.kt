// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan

import com.wgnetaudit.core.common.net.Ipv4Cidr
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.IOException

/** Wake-on-LAN desde la app (FR-INT-22). */
class WakeOnLanSenderTest {
    private val lan = Ipv4Cidr.parse("192.168.1.0/24")

    @Test
    fun `envia por la subred wifi y explica los fallos`() = runBlocking {
        val sent = mutableListOf<Pair<String, Ipv4Cidr>>()
        val ok = WakeOnLanSender({ lan }, { mac, net -> sent += mac to net })
        assertEquals(WakeResult.SENT, ok.wake("00-11-22-AA-BB-CC"))
        assertEquals(listOf("00:11:22:aa:bb:cc" to lan), sent)
        assertEquals(WakeResult.INVALID_MAC, ok.wake("hola"))
        assertEquals(WakeResult.NO_WIFI, WakeOnLanSender({ null }, { _, _ -> error("no") }).wake("001122aabbcc"))
        assertEquals(WakeResult.FAILED, WakeOnLanSender({ lan }, { _, _ -> throw IOException("red") }).wake("001122aabbcc"))
        assertEquals(1, sent.size)
    }
}
