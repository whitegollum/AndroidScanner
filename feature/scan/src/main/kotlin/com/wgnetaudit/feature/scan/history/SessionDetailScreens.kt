// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan.history

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.wgnetaudit.core.model.audit.AcceptedRisks
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.history.ScanHistory
import com.wgnetaudit.core.model.history.ScanSnapshot
import com.wgnetaudit.feature.scan.HostDetailScreen
import com.wgnetaudit.feature.scan.SessionFindingRoute
import com.wgnetaudit.feature.scan.SessionHostRoute
import com.wgnetaudit.feature.scan.findings.FindingDetailScreen
import com.wgnetaudit.feature.scan.findings.FindingDetailUiState
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle

/** Instantánea guardada con los riesgos aceptados actuales aplicados a sus hallazgos. */
private fun snapshotFlow(history: ScanHistory, accepted: AcceptedRisks, id: Long, scope: kotlinx.coroutines.CoroutineScope): StateFlow<ScanSnapshot?> {
    val raw = MutableStateFlow<ScanSnapshot?>(null)
    scope.launch { raw.value = history.snapshot(id) }
    return combine(raw, accepted.accepted) { s, acc ->
        s?.copy(findings = s.findings.map { f -> f.copy(acceptedReason = acc[f.key]) })
    }.stateIn(scope, SharingStarted.WhileSubscribed(5_000), null)
}

data class SessionHostUiState(val host: Host? = null, val findings: List<Finding> = emptyList())

@HiltViewModel
class SessionHostViewModel @Inject constructor(savedStateHandle: SavedStateHandle, history: ScanHistory, accepted: AcceptedRisks) : ViewModel() {
    private val route = savedStateHandle.toRoute<SessionHostRoute>()
    val sessionId: Long = route.id
    val state: StateFlow<SessionHostUiState> = combine(snapshotFlow(history, accepted, route.id, viewModelScope), MutableStateFlow(route.ip)) { s, ip ->
        val host = s?.hosts?.firstOrNull { it.ip.toString() == ip }
        SessionHostUiState(host, s?.findings?.filter { host != null && it.hostIp == host.ip }.orEmpty())
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), SessionHostUiState())
}

@HiltViewModel
class SessionFindingViewModel @Inject constructor(savedStateHandle: SavedStateHandle, history: ScanHistory, private val accepted: AcceptedRisks) : ViewModel() {
    private val route = savedStateHandle.toRoute<SessionFindingRoute>()
    val state: StateFlow<FindingDetailUiState> = snapshotFlow(history, accepted, route.id, viewModelScope).let { flow ->
        combine(flow, MutableStateFlow(route.key)) { s, key ->
            val finding = s?.findings?.firstOrNull { it.key == key }
            FindingDetailUiState(finding, finding?.hostIp?.let { ip -> s.hosts.firstOrNull { it.ip == ip } })
        }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), FindingDetailUiState(null, null))
    }

    fun accept(reason: String) {
        viewModelScope.launch { accepted.accept(route.key, reason.trim()) }
    }

    fun revoke() {
        viewModelScope.launch { accepted.revoke(route.key) }
    }
}

@Composable
internal fun SessionHostScreenRoute(
    onBack: () -> Unit,
    onOpenFinding: (Long, String) -> Unit,
    onInteract: (com.wgnetaudit.interact.Interaction) -> Unit,
    viewModel: SessionHostViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    HostDetailScreen(state.host, onBack, state.findings, { key -> onOpenFinding(viewModel.sessionId, key) }, onInteract)
}

@Composable
internal fun SessionFindingScreenRoute(onBack: () -> Unit, viewModel: SessionFindingViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    FindingDetailScreen(state, onBack, viewModel::accept, viewModel::revoke)
}
