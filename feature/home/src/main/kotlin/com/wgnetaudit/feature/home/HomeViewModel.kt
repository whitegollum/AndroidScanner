// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.core.model.network.NetworkAuthorizations
import com.wgnetaudit.core.model.network.NetworkKey
import com.wgnetaudit.core.model.network.NetworkState
import com.wgnetaudit.core.model.network.ScanEligibility
import com.wgnetaudit.core.model.network.ScanEligibilityPolicy
import com.wgnetaudit.core.model.network.ScanSegments
import com.wgnetaudit.core.model.settings.ScanSettings
import com.wgnetaudit.core.model.settings.UserSettings
import kotlinx.coroutines.flow.first
import com.wgnetaudit.core.model.audit.AccessPoint
import com.wgnetaudit.core.model.history.NetworkKeys
import com.wgnetaudit.core.model.history.ScanHistory
import com.wgnetaudit.core.model.history.SessionStatus
import com.wgnetaudit.core.model.history.SessionSummary
import com.wgnetaudit.scan.engine.DiscoveryPhase
import com.wgnetaudit.scan.engine.ResumePoint
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.serialization.json.Json
import com.wgnetaudit.core.model.audit.WifiObservation
import com.wgnetaudit.net.platform.NetworkInfoSource
import com.wgnetaudit.net.platform.WifiScanSource
import com.wgnetaudit.scan.discovery.TimingProfile
import com.wgnetaudit.scan.ports.PortSelection
import com.wgnetaudit.scan.engine.ScanRequest
import com.wgnetaudit.scan.engine.ScanController
import com.wgnetaudit.scan.engine.ScanStatus
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

/** Diálogo de confirmación de autorización antes del primer escaneo de una red (ETH-02). */
data class AuthorizationPrompt(
    val networkName: String?,
    /** `false` si el sistema oculta SSID/BSSID: no se puede recordar y se preguntará cada vez. */
    val canRemember: Boolean,
)


sealed interface HomeUiState {
    data object Loading : HomeUiState
    data class Ready(
        val network: NetworkState,
        val eligibility: ScanEligibility,
        val scanStatus: ScanStatus = ScanStatus.IDLE,
        val lastScanHostCount: Int = 0,
        val authorizationPrompt: AuthorizationPrompt? = null,
        val settings: ScanSettings = ScanSettings(),
        /** Clave de la red actual en el historial, si se puede escanear (FR-REP-01). */
        val historyKey: String? = null,
        val hasHistory: Boolean = false,
        /** Último escaneo interrumpido de esta red, para reanudarlo (§9.4). */
        val interrupted: SessionSummary? = null,
        /** Segmentos elegidos para esta subred grande, si el usuario cambió los de por defecto (FR-NET-02). */
        val segments: ScanSegments? = null,
    ) : HomeUiState
}

sealed interface HomeNavigation {
    data object OpenScan : HomeNavigation
    data class OpenHistory(val networkKey: String) : HomeNavigation
}

@OptIn(ExperimentalCoroutinesApi::class)
@HiltViewModel
class HomeViewModel(
    networkInfoSource: NetworkInfoSource,
    private val authorizations: NetworkAuthorizations,
    private val scanController: ScanController,
    private val settings: UserSettings,
    private val wifiScan: suspend () -> List<AccessPoint>?,
    private val history: ScanHistory,
    private val segmentStore: SegmentSelectionStore = SegmentSelectionStore(),
) : ViewModel() {

    @Inject
    constructor(
        networkInfoSource: NetworkInfoSource,
        authorizations: NetworkAuthorizations,
        scanController: ScanController,
        settings: UserSettings,
        wifiScanSource: WifiScanSource,
        history: ScanHistory,
        segmentStore: SegmentSelectionStore,
    ) : this(networkInfoSource, authorizations, scanController, settings, wifiScanSource::accessPoints, history, segmentStore)


    /** Cada incremento vuelve a registrar el callback de red (p. ej. tras conceder ubicación). */
    private val refreshes = MutableStateFlow(0)
    private val prompt = MutableStateFlow<AuthorizationPrompt?>(null)
    private val navigationChannel = Channel<HomeNavigation>(Channel.BUFFERED)

    val navigation: Flow<HomeNavigation> = navigationChannel.receiveAsFlow()

    private val network: StateFlow<NetworkState?> = refreshes
        .flatMapLatest { networkInfoSource.observe() }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), null)

    /** Clave del historial de la red actual y sus escaneos guardados. */
    private val historyInfo: Flow<Pair<String?, List<SessionSummary>>> = network
        .map { net -> (net as? NetworkState.Wifi)?.let(::historyKeyOf) }
        .distinctUntilChanged()
        .flatMapLatest { key -> if (key == null) flowOf(null to emptyList()) else history.sessions(key).map { key to it } }

    private val baseState = combine(network, scanController.state, prompt, settings.scan) { net, scan, auth, opts ->
        if (net == null) {
            HomeUiState.Loading
        } else {
            HomeUiState.Ready(
                network = net,
                eligibility = ScanEligibilityPolicy.evaluate(net),
                scanStatus = scan.status,
                lastScanHostCount = scan.hosts.size,
                authorizationPrompt = auth,
                settings = opts,
            )
        }
    }

    val uiState: StateFlow<HomeUiState> = combine(baseState, historyInfo, segmentStore.all) { base, (key, sessions), segments ->
        if (base !is HomeUiState.Ready) {
            base
        } else {
            base.copy(
                segments = (base.network as? NetworkState.Wifi)?.link?.subnet?.let { segments[it] },
                historyKey = key,
                hasHistory = sessions.isNotEmpty(),
                interrupted = sessions.firstOrNull()?.takeIf { it.status == SessionStatus.INTERRUPTED },
            )
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), HomeUiState.Loading)

    /** Llamar tras cambios de permisos o al volver de Ajustes del sistema. */
    fun refresh() {
        refreshes.update { it + 1 }
    }

    fun onAuditClicked() {
        val wifi = currentWifi() ?: return
        val key = NetworkKey.from(wifi.wifi)
        viewModelScope.launch {
            if (key != null && authorizations.isAuthorized(key)) {
                startScan(wifi)
            } else {
                prompt.value = AuthorizationPrompt(networkName = wifi.wifi?.ssid, canRemember = key != null)
            }
        }
    }

    fun onAuthorizationConfirmed() {
        val wifi = currentWifi() ?: return
        prompt.value = null
        viewModelScope.launch {
            val key = NetworkKey.from(wifi.wifi)
            val subnet = wifi.link.subnet
            if (key != null && subnet != null) authorizations.authorize(key, subnet, wifi.link.gateway)
            startScan(wifi)
        }
    }

    fun onAuthorizationDismissed() {
        prompt.value = null
    }

    fun onHistoryClicked() {
        (uiState.value as? HomeUiState.Ready)?.historyKey?.let { navigationChannel.trySend(HomeNavigation.OpenHistory(it)) }
    }

    /** Reanuda un escaneo interrumpido desde su última fase completada (§9.4). */
    fun onResumeClicked() {
        val session = (uiState.value as? HomeUiState.Ready)?.interrupted ?: return
        viewModelScope.launch {
            val request = history.requestJson(session.id)
                ?.let { runCatching { RESUME_JSON.decodeFromString(ScanRequest.serializer(), it) }.getOrNull() }
                ?: return@launch
            val snapshot = history.snapshot(session.id)
            val phase = session.checkpointPhase?.let { runCatching { DiscoveryPhase.valueOf(it) }.getOrNull() }
            val resume = if (phase != null && snapshot != null) ResumePoint(phase, snapshot.hosts) else null
            scanController.start(request, resume)
            history.delete(session.id)
            navigationChannel.send(HomeNavigation.OpenScan)
        }
    }

    fun onDiscardInterrupted() {
        val session = (uiState.value as? HomeUiState.Ready)?.interrupted ?: return
        viewModelScope.launch { history.delete(session.id) }
    }

    private fun historyKeyOf(wifi: NetworkState.Wifi): String? {
        if (ScanEligibilityPolicy.evaluate(wifi) !is ScanEligibility.Allowed) return null
        val request = ScanRequest.from(wifi.link) ?: return null
        return NetworkKeys.of(wifi.wifi, request.target.toString(), request.gateway)
    }

    fun onViewScanClicked() {
        navigationChannel.trySend(HomeNavigation.OpenScan)
    }

    private fun currentWifi(): NetworkState.Wifi? {
        val state = network.value as? NetworkState.Wifi ?: return null
        return state.takeIf { ScanEligibilityPolicy.evaluate(it) is ScanEligibility.Allowed }
    }

    private suspend fun startScan(wifi: NetworkState.Wifi) {
        val opts = settings.scan.first()
        val accessPoints = wifiScan()
        val observation = WifiObservation(wifi.wifi, accessPoints.orEmpty(), scanAvailable = accessPoints != null)
        val request = ScanRequest.from(
            wifi.link,
            profile = runCatching { TimingProfile.valueOf(opts.profile) }.getOrDefault(TimingProfile.NORMAL),
            ports = runCatching { PortSelection.valueOf(opts.ports) }.getOrDefault(PortSelection.QUICK),
            snmpPublic = opts.snmpPublic,
            wifi = observation,
            segments = wifi.link.subnet?.let(segmentStore::get),
            deviceChecks = opts.deviceChecks,
        ) ?: return
        scanController.start(request)
        navigationChannel.send(HomeNavigation.OpenScan)
    }

    private companion object {
        const val STOP_TIMEOUT_MS = 5_000L
        val RESUME_JSON = Json { ignoreUnknownKeys = true }
    }
}
