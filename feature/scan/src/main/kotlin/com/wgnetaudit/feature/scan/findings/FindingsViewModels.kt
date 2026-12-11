// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan.findings

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.wgnetaudit.core.model.audit.AcceptedRisks
import com.wgnetaudit.core.model.audit.Assessment
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.history.HostIdentity
import com.wgnetaudit.core.model.history.NewDeviceTracker
import com.wgnetaudit.feature.scan.FindingDetailRoute
import com.wgnetaudit.intel.rules.AuditInput
import com.wgnetaudit.intel.rules.RuleEngine
import com.wgnetaudit.intel.rules.Scoring
import com.wgnetaudit.scan.engine.ScanController
import com.wgnetaudit.scan.engine.ScanState
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

/** Evalúa las reglas sobre el escaneo actual y aplica los riesgos aceptados (FR-RISK-01..04). */
internal fun assessmentFlow(controller: ScanController, accepted: AcceptedRisks, tracker: NewDeviceTracker): Flow<Assessment?> =
    combine(controller.state, accepted.accepted, tracker.newDevices) { state, acceptedMap, newDevices ->
        if (state.request == null || state.hosts.isEmpty()) null else Scoring.assess(RuleEngine.evaluate(auditInput(state, newDevices)), acceptedMap)
    }.distinctUntilChanged()

internal fun auditInput(state: ScanState, newDevices: Set<com.wgnetaudit.core.common.net.Ipv4Address>) = AuditInput(
    hosts = state.hosts,
    gateway = state.request?.gateway,
    dnsServers = state.request?.dnsServers.orEmpty(),
    wifi = state.request?.wifi,
    identities = HostIdentity.identities(state.hosts),
    newDevices = newDevices,
    discoveryComplete = state.status == com.wgnetaudit.scan.engine.ScanStatus.COMPLETED,
)

data class FindingsUiState(val assessment: Assessment?, val hosts: List<Host>)

@HiltViewModel
class FindingsViewModel @Inject constructor(
    controller: ScanController,
    accepted: AcceptedRisks,
    tracker: NewDeviceTracker,
) : ViewModel() {
    val state: StateFlow<FindingsUiState> = combine(assessmentFlow(controller, accepted, tracker), controller.state) { a, s -> FindingsUiState(a, s.hosts) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), FindingsUiState(null, emptyList()))
}

data class FindingDetailUiState(val finding: Finding?, val host: Host?)

@HiltViewModel
class FindingDetailViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    controller: ScanController,
    private val accepted: AcceptedRisks,
    tracker: NewDeviceTracker,
) : ViewModel() {
    private val key = savedStateHandle.toRoute<FindingDetailRoute>().key

    val state: StateFlow<FindingDetailUiState> = combine(assessmentFlow(controller, accepted, tracker), controller.state) { a, s ->
        val finding = a?.findings?.firstOrNull { it.key == key }
        FindingDetailUiState(finding, finding?.hostIp?.let { ip -> s.hosts.firstOrNull { it.ip == ip } })
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), FindingDetailUiState(null, null))

    fun accept(reason: String) {
        viewModelScope.launch { accepted.accept(key, reason.trim()) }
    }

    fun revoke() {
        viewModelScope.launch { accepted.revoke(key) }
    }
}

/** Hallazgos de un dispositivo, para su pantalla de detalle. */
internal fun Flow<Assessment?>.forHost(host: Flow<Host?>): Flow<List<Finding>> =
    combine(host) { a, h -> a?.findings?.filter { it.hostIp != null && it.hostIp == h?.ip }.orEmpty() }
