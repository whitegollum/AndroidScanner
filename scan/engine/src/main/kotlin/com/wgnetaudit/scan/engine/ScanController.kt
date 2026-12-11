// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.engine

import com.wgnetaudit.core.model.discovery.Host
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class ScanStatus { IDLE, RUNNING, COMPLETED, CANCELLED, FAILED }

data class ScanState(
    val status: ScanStatus = ScanStatus.IDLE,
    val request: ScanRequest? = null,
    val phase: DiscoveryPhase? = null,
    val progress: Float = 0f,
    val hosts: List<Host> = emptyList(),
    val icmpMethod: String? = null,
    val startedAtMillis: Long? = null,
    val durationMillis: Long? = null,
    val error: String? = null,
    /** Cifra de cada fase terminada (FR-PORT-07). */
    val phaseSummaries: Map<DiscoveryPhase, Int> = emptyMap(),
    /** Hosts al empezar la fase en curso, para calcular su cifra al terminar. */
    internal val phaseStartHosts: List<Host> = emptyList(),
) {
    val isRunning: Boolean get() = status == ScanStatus.RUNNING
}

/**
 * Ejecuta un escaneo cada vez en un ámbito de aplicación: sobrevive a la navegación entre pantallas.
 * El estado se publica como [StateFlow] para la UI (FR-PORT-05: progreso y cancelación inmediata).
 */
class ScanController(
    private val orchestrator: DiscoveryOrchestrator,
    private val scope: CoroutineScope,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val _state = MutableStateFlow(ScanState())
    val state: StateFlow<ScanState> = _state.asStateFlow()

    private var job: Job? = null

    fun start(request: ScanRequest, resume: ResumePoint? = null) {
        job?.cancel()
        val startedAt = clock()
        _state.value = ScanState(status = ScanStatus.RUNNING, request = request, startedAtMillis = startedAt, hosts = resume?.hosts.orEmpty())
        job = scope.launch {
            try {
                orchestrator.run(request, resume).collect { event -> _state.update { it.reduce(event) } }
                finish(ScanStatus.COMPLETED, startedAt)
            } catch (e: CancellationException) {
                finish(ScanStatus.CANCELLED, startedAt)
                throw e
            } catch (e: Exception) {
                finish(ScanStatus.FAILED, startedAt, e.message ?: e::class.simpleName)
            }
        }
    }

    fun cancel() {
        job?.cancel()
    }

    private fun finish(status: ScanStatus, startedAt: Long, error: String? = null) {
        _state.update {
            if (it.startedAtMillis != startedAt) {
                it
            } else {
                val closed = if (status == ScanStatus.COMPLETED) it.closePhase() else it
                closed.copy(status = status, durationMillis = clock() - startedAt, error = error)
            }
        }
    }

    private fun ScanState.reduce(event: DiscoveryEvent): ScanState = when (event) {
        is DiscoveryEvent.PhaseStarted -> closePhase().copy(phase = event.phase, phaseStartHosts = hosts)
        is DiscoveryEvent.Progress -> copy(progress = maxOf(progress, event.fraction))
        is DiscoveryEvent.HostsChanged -> copy(hosts = event.hosts)
        is DiscoveryEvent.IcmpMethodSelected -> copy(icmpMethod = event.name)
        is DiscoveryEvent.Finished -> copy(progress = 1f)
    }

    private fun ScanState.closePhase(): ScanState {
        val current = phase ?: return this
        if (current in phaseSummaries) return this
        return copy(phaseSummaries = phaseSummaries + (current to PhaseSummary.measure(current, phaseStartHosts, hosts)))
    }
}
