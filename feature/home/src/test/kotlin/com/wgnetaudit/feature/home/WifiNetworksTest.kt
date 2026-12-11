// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.wgnetaudit.core.model.audit.AccessPoint
import com.wgnetaudit.core.model.network.WifiBand
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.ui.theme.WgTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w411dp-h2400dp")
class WifiNetworksTest {
    @get:Rule
    val rule = createComposeRule()

    private val aps = listOf(
        AccessPoint("MiCasa", "aa:00:00:00:00:01", "[RSN-PSK-CCMP][ESS]", 5180, -50),
        AccessPoint("MiCasa", "aa:00:00:00:00:02", "[RSN-PSK-CCMP][ESS][WPS]", 2437, -70),
        AccessPoint("Cafe", "bb:00:00:00:00:01", "[ESS]", 2412, -40),
        AccessPoint("Vecino", "cc:00:00:00:00:01", "[RSN-SAE-CCMP][ESS]", 5500, -80),
        AccessPoint("Viejo", "dd:00:00:00:00:01", "[WEP][ESS]", 2462, -60),
        AccessPoint("Trabajo", "ee:00:00:00:00:01", "[RSN-PSK-CCMP][ESS]", 2412, -85),
        AccessPoint(null, "ff:00:00:00:00:01", "[RSN-PSK-CCMP][ESS]", 2412, -55),
    )

    @Test
    fun `agrupa por ssid y ordena conectada, guardadas y senal`() {
        val list = NearbyNetworks.group(aps, connectedSsid = "MiCasa", connectedBssid = "AA:00:00:00:00:01", saved = setOf("Trabajo"))
        assertEquals(listOf("MiCasa", "Trabajo", "Cafe", null, "Viejo", "Vecino"), list.map { it.ssid })
        val home = list.first()
        assertTrue(home.connected && home.saved && home.wps)
        assertEquals(2, home.apCount)
        assertEquals(-50, home.levelDbm)
        assertEquals(setOf(WifiBand.GHZ_2_4, WifiBand.GHZ_5), home.bands)
        assertTrue(list.single { it.ssid == "Cafe" }.insecure)
        assertTrue(list.single { it.ssid == "Viejo" }.insecure)
        assertFalse(list.single { it.ssid == "Vecino" }.insecure)
        assertTrue(list.single { it.ssid == "Trabajo" }.saved)
    }

    @Test
    fun `metodo de conexion segun la red y la version de Android`() {
        val list = NearbyNetworks.group(aps, "MiCasa", null, setOf("Trabajo")).associateBy { it.ssid }
        fun m(ssid: String?, sdk: Int = 35) = NearbyNetworks.connectMethod(list.getValue(ssid), sdk)
        assertEquals(ConnectMethod.NONE, m("MiCasa"))
        assertEquals(ConnectMethod.SYSTEM_PANEL, m("Trabajo"))
        assertEquals(ConnectMethod.SUGGEST_OPEN, m("Cafe"))
        assertEquals(ConnectMethod.SUGGEST_PASSWORD, m("Vecino"))
        assertEquals("WEP no se puede proponer", ConnectMethod.SYSTEM_PANEL, m("Viejo"))
        assertEquals("Red oculta", ConnectMethod.SYSTEM_PANEL, m(null))
        assertEquals("Android 10 no tiene ACTION_WIFI_ADD_NETWORKS", ConnectMethod.SYSTEM_PANEL, m("Vecino", 29))
    }

    @Test
    fun `validez de la contrasena wpa`() {
        assertFalse(NearbyNetworks.isValidPassphrase("corta", WifiSecurity.WPA2_PSK))
        assertTrue(NearbyNetworks.isValidPassphrase("suficiente", WifiSecurity.WPA2_PSK))
        assertTrue(NearbyNetworks.isValidPassphrase("a".repeat(64), WifiSecurity.WPA2_PSK))
        assertFalse(NearbyNetworks.isValidPassphrase("z".repeat(64), WifiSecurity.WPA2_PSK))
        assertTrue(NearbyNetworks.isValidPassphrase("corta", WifiSecurity.WPA3_SAE))
    }

    @Test
    fun `muestra etiquetas, abre el panel y avisa antes de una red abierta`() {
        var suggested: Pair<String?, String?>? = null
        var panel = 0
        val networks = NearbyNetworks.group(aps, "MiCasa", null, setOf("Trabajo"))
        rule.setContent {
            WgTheme(dynamicColor = false) {
                WifiNetworksScreen(
                    state = WifiNetworksState(networks = networks, loading = false),
                    needsPermission = false,
                    actions = WifiNetworksActions(
                        onOpenPanel = { panel++ },
                        onSuggest = { n, p -> suggested = n.ssid to p },
                    ),
                    sdkInt = 35,
                )
            }
        }
        rule.onNodeWithText("Connected · WPS").assertExists()
        rule.onNodeWithText("Saved").assertExists()
        rule.onNodeWithText("Open").assertExists()
        rule.onNodeWithText("WEP (broken)").assertExists()

        // Orden: MiCasa (sin botón), Trabajo, Cafe, oculta, Viejo, Vecino.
        val connect = rule.onAllNodesWithText("Connect")
        connect[0].performClick()
        assertEquals(1, panel)

        connect[1].performClick()
        rule.onNodeWithText("Open network").assertExists()
        dialogConnect().performClick()
        assertEquals("Cafe" to null, suggested)
        // El diálogo de contraseña (campo de texto en un Dialog) no llega a quedar inactivo en Robolectric;
        // su lógica se prueba en `validez de la contrasena wpa` y `metodo de conexion…`.
    }

    @Test
    fun `sin resultados explica por que`() {
        rule.setContent {
            WgTheme(dynamicColor = false) {
                WifiNetworksScreen(WifiNetworksState(loading = false, unavailable = true, throttled = true), needsPermission = true, actions = WifiNetworksActions())
            }
        }
        rule.onNodeWithText("Permission needed to see nearby networks").assertExists()
        rule.onNodeWithText("Android did not run a new scan").assertExists()
        rule.onNodeWithText("Android did not return", substring = true).assertExists()
    }

    /** El botón del diálogo es el último "Connect" (el diálogo va en su propia ventana). */
    private fun dialogConnect() = rule.onAllNodesWithText("Connect").let { it[it.fetchSemanticsNodes().size - 1] }
}
