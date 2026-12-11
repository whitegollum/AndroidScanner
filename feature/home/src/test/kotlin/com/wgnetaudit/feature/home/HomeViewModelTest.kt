// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import app.cash.turbine.test
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.network.LinkInfo
import com.wgnetaudit.core.model.network.NetworkAuthorizations
import com.wgnetaudit.core.model.network.NetworkKey
import com.wgnetaudit.core.model.network.NetworkState
import com.wgnetaudit.core.model.network.ScanEligibility
import com.wgnetaudit.core.model.network.Transport
import com.wgnetaudit.core.model.network.WifiDetails
import com.wgnetaudit.core.model.network.WifiDetailsAvailability
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.model.network.WifiStandard
import com.wgnetaudit.core.model.settings.ScanSettings
import com.wgnetaudit.core.model.settings.UserSettings
import com.wgnetaudit.core.model.history.ScanHistory
import com.wgnetaudit.core.model.history.ScanSnapshot
import com.wgnetaudit.core.model.history.SessionSummary
import com.wgnetaudit.net.platform.NetworkInfoSource
import com.wgnetaudit.scan.discovery.DiscoveryHit
import com.wgnetaudit.scan.discovery.TimingProfile
import com.wgnetaudit.scan.engine.DiscoveryOrchestrator
import com.wgnetaudit.scan.engine.DiscoverySources
import com.wgnetaudit.scan.engine.ScanController
import com.wgnetaudit.scan.engine.ScanStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class HomeViewModelTest {

    private class FakeSource(initial: NetworkState = NetworkState.Disconnected) : NetworkInfoSource {
        val state = MutableStateFlow(initial)
        var subscriptions = 0
        override fun observe(): Flow<NetworkState> {
            subscriptions++
            return state
        }
    }

    private class FakeAuthorizations(var authorized: Set<NetworkKey> = emptySet()) : NetworkAuthorizations {
        val saved = mutableListOf<NetworkKey>()
        override suspend fun isAuthorized(key: NetworkKey) = key in authorized
        override suspend fun authorize(key: NetworkKey, subnet: Ipv4Cidr, gateway: Ipv4Address?) {
            saved += key
            authorized = authorized + key
        }
    }

    private object FakeSecrets : UserSettings {
        override val scan: Flow<ScanSettings> = MutableStateFlow(ScanSettings())
        override suspend fun update(change: (ScanSettings) -> ScanSettings) = Unit
        override suspend fun clearAllData() = Unit
    }

    private object FakeHistory : ScanHistory {
        override fun sessions(networkKey: String): Flow<List<SessionSummary>> = MutableStateFlow(emptyList())
        override suspend fun summary(id: Long): SessionSummary? = null
        override suspend fun snapshot(id: Long): ScanSnapshot? = null
        override suspend fun requestJson(id: Long): String? = null
        override suspend fun begin(networkKey: String, target: String, startedAtMillis: Long, requestJson: String) = 1L
        override suspend fun checkpoint(id: Long, phase: String, snapshot: ScanSnapshot) = Unit
        override suspend fun finish(id: Long, status: com.wgnetaudit.core.model.history.SessionStatus, snapshot: ScanSnapshot) = Unit
        override suspend fun markRunningAsInterrupted() = 0
        override suspend fun latestInterrupted(networkKey: String): SessionSummary? = null
        override suspend fun delete(id: Long) = Unit
    }

    private object NoSources : DiscoverySources {
        override val icmpMethod: String? = null
        override fun icmp(hosts: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> = emptyFlow()
        override fun tcpPing(hosts: List<Ipv4Address>, profile: TimingProfile, onHostDone: () -> Unit): Flow<DiscoveryHit> = emptyFlow()
        override fun passive(scope: com.wgnetaudit.core.common.net.AddressScope, profile: TimingProfile): Flow<DiscoveryHit> = emptyFlow()
        override fun names(alive: List<Ipv4Address>, dnsServers: List<Ipv4Address>, profile: TimingProfile): Flow<DiscoveryHit> = emptyFlow()
        override fun arp(scope: com.wgnetaudit.core.common.net.AddressScope): List<DiscoveryHit> = emptyList()
        override fun acquireMulticast(): AutoCloseable = AutoCloseable { }
    }

    private val homeWifi = NetworkState.Wifi(
        link = LinkInfo(
            interfaceName = "wlan0",
            ipv4 = Ipv4Address.parse("192.168.1.34"),
            subnet = Ipv4Cidr.parse("192.168.1.0/24"),
            gateway = Ipv4Address.parse("192.168.1.1"),
            dnsServers = listOf("192.168.1.1"),
            ipv6Addresses = emptyList(),
            metered = false,
        ),
        wifi = WifiDetails("MiCasa", "AA:BB:CC:DD:EE:FF", 5180, -50, 866, WifiStandard.WIFI_6, WifiSecurity.WPA2_PSK),
        wifiDetailsAvailability = WifiDetailsAvailability.AVAILABLE,
    )
    private val homeKey = NetworkKey("MiCasa", "aa:bb:cc:dd:ee:ff")

    @Before
    fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun TestScope.controller() = ScanController(DiscoveryOrchestrator(NoSources), backgroundScope)

    @Test
    fun `emite el estado de red con su elegibilidad`() = runTest {
        val source = FakeSource()
        val viewModel = HomeViewModel(source, FakeAuthorizations(), controller(), FakeSecrets, { null }, FakeHistory)

        viewModel.uiState.test {
            assertEquals(
                ScanEligibility.Blocked(ScanEligibility.BlockReason.NO_CONNECTION),
                (awaitItem() as HomeUiState.Ready).eligibility,
            )
            source.state.value = NetworkState.NonWifi(Transport.VPN)
            assertEquals(
                ScanEligibility.Blocked(ScanEligibility.BlockReason.VPN_ACTIVE),
                (awaitItem() as HomeUiState.Ready).eligibility,
            )
        }
    }

    @Test
    fun `refresh vuelve a suscribirse a la fuente`() = runTest {
        val source = FakeSource()
        val viewModel = HomeViewModel(source, FakeAuthorizations(), controller(), FakeSecrets, { null }, FakeHistory)
        viewModel.uiState.test {
            awaitItem()
            assertEquals(1, source.subscriptions)
            viewModel.refresh()
            assertEquals(2, source.subscriptions)
            cancelAndIgnoreRemainingEvents()
        }
    }

    @Test
    fun `red no autorizada pide confirmacion, la guarda y lanza el escaneo`() = runTest {
        val auth = FakeAuthorizations()
        val controller = controller()
        val viewModel = HomeViewModel(FakeSource(homeWifi), auth, controller, FakeSecrets, { null }, FakeHistory)

        viewModel.uiState.test {
            awaitItem()
            viewModel.onAuditClicked()
            val prompt = (awaitItem() as HomeUiState.Ready).authorizationPrompt
            assertEquals(AuthorizationPrompt("MiCasa", canRemember = true), prompt)

            viewModel.navigation.test {
                viewModel.onAuthorizationConfirmed()
                assertEquals(HomeNavigation.OpenScan, awaitItem())
            }
            assertEquals(listOf(homeKey), auth.saved)
            assertTrue(controller.state.value.status != ScanStatus.IDLE)
            assertNull((expectMostRecentItem() as HomeUiState.Ready).authorizationPrompt)
        }
    }

    @Test
    fun `red ya autorizada escanea sin preguntar`() = runTest {
        val controller = controller()
        val viewModel = HomeViewModel(FakeSource(homeWifi), FakeAuthorizations(setOf(homeKey)), controller, FakeSecrets, { null }, FakeHistory)
        viewModel.uiState.test {
            awaitItem()
            viewModel.navigation.test {
                viewModel.onAuditClicked()
                assertEquals(HomeNavigation.OpenScan, awaitItem())
            }
            assertNull((expectMostRecentItem() as HomeUiState.Ready).authorizationPrompt)
        }
    }

    @Test
    fun `sin ssid visible se pregunta cada vez sin guardar`() = runTest {
        val auth = FakeAuthorizations()
        val hidden = homeWifi.copy(wifi = null, wifiDetailsAvailability = WifiDetailsAvailability.MISSING_LOCATION_PERMISSION)
        val viewModel = HomeViewModel(FakeSource(hidden), auth, controller(), FakeSecrets, { null }, FakeHistory)
        viewModel.uiState.test {
            awaitItem()
            viewModel.onAuditClicked()
            assertEquals(AuthorizationPrompt(null, canRemember = false), (awaitItem() as HomeUiState.Ready).authorizationPrompt)
            viewModel.onAuthorizationConfirmed()
            cancelAndIgnoreRemainingEvents()
        }
        assertEquals(emptyList<NetworkKey>(), auth.saved)
    }
}
