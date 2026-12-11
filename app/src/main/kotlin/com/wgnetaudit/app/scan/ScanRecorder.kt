// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.app.scan

import com.wgnetaudit.app.di.ApplicationScope
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.AcceptedRisks
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.history.DeviceInventory
import com.wgnetaudit.core.model.history.HostIdentity
import com.wgnetaudit.core.model.history.NetworkKeys
import com.wgnetaudit.core.model.history.NewDeviceTracker
import com.wgnetaudit.core.model.history.ScanHistory
import com.wgnetaudit.core.model.history.ScanSnapshot
import com.wgnetaudit.core.model.history.SeenDevice
import com.wgnetaudit.core.model.history.SessionStatus
import com.wgnetaudit.intel.rules.AuditInput
import com.wgnetaudit.intel.rules.RuleEngine
import com.wgnetaudit.intel.rules.Scoring
import com.wgnetaudit.scan.engine.DiscoveryPhase
import com.wgnetaudit.scan.engine.ScanController
import com.wgnetaudit.scan.engine.ScanRequest
import com.wgnetaudit.scan.engine.ScanState
import com.wgnetaudit.scan.engine.ScanStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Guarda cada escaneo en el historial cifrado (FR-REP-01): un punto de reanudación al cerrar cada
 * fase (§9.4) y, al terminar, los hallazgos, la nota y la actualización del inventario (FR-DISC-06).
 */
@Singleton
class ScanRecorder @Inject constructor(
    private val controller: ScanController,
    private val history: ScanHistory,
    private val inventory: DeviceInventory,
    private val accepted: AcceptedRisks,
    @param:ApplicationScope private val scope: CoroutineScope,
) : NewDeviceTracker {

    private val _newDevices = MutableStateFlow<Set<Ipv4Address>>(emptySet())
    override val newDevices: StateFlow<Set<Ipv4Address>> = _newDevices.asStateFlow()

    private var sessionId: Long? = null
    private var sessionStartedAt: Long? = null
    private var lastPhase: DiscoveryPhase? = null

    fun start() {
        scope.launch {
            // Lo que seguía "en curso" al arrancar el proceso se interrumpió (PLT-10).
            history.markRunningAsInterrupted()
            controller.state.collect { onState(it) }
        }
    }

    private suspend fun onState(state: ScanState) {
        val request = state.request ?: return
        when (state.status) {
            ScanStatus.RUNNING -> {
                if (state.startedAtMillis != sessionStartedAt) {
                    sessionStartedAt = state.startedAtMillis
                    lastPhase = null
                    _newDevices.value = emptySet()
                    sessionId = history.begin(networkKey(request), request.scopeLabel, state.startedAtMillis ?: 0, JSON.encodeToString(ScanRequest.serializer(), request))
                }
                val phase = state.phase
                if (phase != null && phase != lastPhase) {
                    lastPhase = phase
                    val completed = DiscoveryPhase.entries.getOrNull(phase.ordinal - 1)
                    val id = sessionId
                    if (completed != null && id != null) history.checkpoint(id, completed.name, snapshot(state, request))
                }
            }
            ScanStatus.COMPLETED -> finish(state, request, SessionStatus.COMPLETED)
            ScanStatus.CANCELLED -> finish(state, request, SessionStatus.CANCELLED)
            ScanStatus.FAILED -> finish(state, request, SessionStatus.FAILED)
            ScanStatus.IDLE -> Unit
        }
    }

    private suspend fun finish(state: ScanState, request: ScanRequest, status: SessionStatus) {
        val id = sessionId ?: return
        if (state.startedAtMillis != sessionStartedAt) return
        sessionId = null
        val key = networkKey(request)
        if (status != SessionStatus.COMPLETED) {
            history.finish(id, status, snapshot(state, request))
            return
        }
        val identities = HostIdentity.identities(state.hosts)
        val known = inventory.knownIdentities(key)
        // En el primer escaneo de una red todo forma la línea base: nada es "nuevo".
        val newIps = if (known.isEmpty()) emptySet() else state.hosts.filter { identities[it.ip] !in known }.map { it.ip }.toSet()
        _newDevices.value = newIps
        val findings: List<Finding> = RuleEngine.evaluate(
            AuditInput(state.hosts, request.gateway, request.dnsServers, request.wifi, identities = identities, newDevices = newIps, discoveryComplete = true),
        )
        val assessment = Scoring.assess(findings, accepted.accepted.first())
        history.finish(id, status, snapshot(state, request).copy(findings = assessment.findings, score = assessment.score, grade = assessment.grade))
        val now = System.currentTimeMillis()
        inventory.recordSeen(key, state.hosts.map { SeenDevice(identities.getValue(it.ip), it.ip.toString(), it.displayName, it.deviceType, it.mac) }, now)
    }

    private fun snapshot(state: ScanState, request: ScanRequest) = ScanSnapshot(
        networkKey = networkKey(request),
        networkName = request.wifi?.connected?.ssid,
        target = request.scopeLabel,
        gateway = request.gateway,
        startedAtMillis = state.startedAtMillis ?: 0,
        finishedAtMillis = state.durationMillis?.let { (state.startedAtMillis ?: 0) + it },
        hosts = state.hosts,
        wifi = request.wifi,
        identities = HostIdentity.identities(state.hosts).mapKeys { it.key.toString() },
    )

    companion object {
        val JSON = Json { ignoreUnknownKeys = true }

        fun networkKey(request: ScanRequest): String = NetworkKeys.of(request.wifi?.connected, request.target.toString(), request.gateway)
    }
}
