// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.AcceptedRisks
import com.wgnetaudit.core.model.audit.Assessment
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.history.NewDeviceTracker
import com.wgnetaudit.feature.scan.findings.assessmentFlow
import com.wgnetaudit.feature.scan.findings.forHost
import com.wgnetaudit.scan.engine.ScanController
import com.wgnetaudit.scan.engine.ScanState
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class ScanViewModel @Inject constructor(
    private val controller: ScanController,
    accepted: AcceptedRisks,
    tracker: NewDeviceTracker,
) : ViewModel() {
    val state: StateFlow<ScanState> = controller.state

    val assessment: StateFlow<Assessment?> = assessmentFlow(controller, accepted, tracker)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    fun cancel() = controller.cancel()

    fun restart() {
        controller.state.value.request?.let(controller::start)
    }
}

@HiltViewModel
class HostDetailViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    controller: ScanController,
    accepted: AcceptedRisks,
    tracker: NewDeviceTracker,
    private val wol: WakeOnLanSender,
) : ViewModel() {
    fun wake(mac: String, onResult: (WakeResult) -> Unit) {
        viewModelScope.launch { onResult(wol.wake(mac)) }
    }

    private val ip: Ipv4Address? = Ipv4Address.parseOrNull(savedStateHandle.toRoute<HostDetailRoute>().ip)

    val host: StateFlow<Host?> = controller.state
        .map { state -> state.hosts.firstOrNull { it.ip == ip } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), controller.state.value.hosts.firstOrNull { it.ip == ip })

    val findings: StateFlow<List<Finding>> = assessmentFlow(controller, accepted, tracker).forHost(host)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())
}
