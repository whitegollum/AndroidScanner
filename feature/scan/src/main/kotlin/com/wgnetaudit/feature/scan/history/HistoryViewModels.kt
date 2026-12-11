// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan.history

import android.content.Context
import android.net.Uri
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.wgnetaudit.core.model.audit.AcceptedRisks
import com.wgnetaudit.core.model.audit.Assessment
import com.wgnetaudit.core.model.history.Anonymizer
import com.wgnetaudit.core.model.history.DeviceInventory
import com.wgnetaudit.core.model.history.KnownDevice
import com.wgnetaudit.core.model.history.ReportDocument
import com.wgnetaudit.core.model.history.ScanDiff
import com.wgnetaudit.core.model.history.ScanHistory
import com.wgnetaudit.core.model.history.ScanSnapshot
import com.wgnetaudit.core.model.history.SessionStatus
import com.wgnetaudit.core.model.history.SessionSummary
import com.wgnetaudit.feature.scan.CompareRoute
import com.wgnetaudit.feature.scan.HistoryRoute
import com.wgnetaudit.feature.scan.InventoryRoute
import com.wgnetaudit.feature.scan.SessionRoute
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

@HiltViewModel
class HistoryViewModel @Inject constructor(savedStateHandle: SavedStateHandle, history: ScanHistory) : ViewModel() {
    val networkKey: String = savedStateHandle.toRoute<HistoryRoute>().networkKey
    val sessions: StateFlow<List<SessionSummary>?> = history.sessions(networkKey)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)
}

data class SessionUiState(
    val summary: SessionSummary? = null,
    val snapshot: ScanSnapshot? = null,
    val assessment: Assessment? = null,
    /** Escaneo completado anterior de la misma red, para comparar. */
    val previousId: Long? = null,
    val loading: Boolean = true,
)

sealed interface ExportResult {
    data object Done : ExportResult
    data class Failed(val message: String) : ExportResult
}

@HiltViewModel
class SessionViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val history: ScanHistory,
    accepted: AcceptedRisks,
    @param:ApplicationContext private val context: Context,
) : ViewModel() {
    val id: Long = savedStateHandle.toRoute<SessionRoute>().id
    private val loaded = MutableStateFlow(SessionUiState())
    private val _export = MutableStateFlow<ExportResult?>(null)
    val export: StateFlow<ExportResult?> = _export.asStateFlow()

    /** Los riesgos aceptados después del escaneo también se reflejan al consultarlo. */
    val state: StateFlow<SessionUiState> = combine(loaded, accepted.accepted) { s, acc ->
        val snap = s.snapshot ?: return@combine s
        val findings = snap.findings.map { f -> acc[f.key]?.let { f.copy(acceptedReason = it) } ?: f.copy(acceptedReason = null) }
        s.copy(assessment = com.wgnetaudit.intel.rules.Scoring.assess(findings).let { a -> a.copy(score = snap.score ?: a.score, grade = snap.grade ?: a.grade) })
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), SessionUiState())

    init {
        viewModelScope.launch {
            val summary = history.summary(id)
            val snapshot = history.snapshot(id)
            val previous = summary?.let { history.previousCompleted(it) }
            loaded.value = SessionUiState(summary, snapshot, null, previous, loading = false)
        }
    }

    fun exportJson(uri: Uri, anonymize: Boolean) = exportTo(uri) { snap, out ->
        val doc = ReportDocument(generator = GENERATOR, generatedAtMillis = System.currentTimeMillis(), anonymized = anonymize, scan = if (anonymize) Anonymizer.apply(snap) else snap)
        out.write(doc.toJson().toByteArray(Charsets.UTF_8))
    }

    fun exportPdf(uri: Uri, anonymize: Boolean) = exportTo(uri) { snap, out ->
        PdfReportWriter(context).write(if (anonymize) Anonymizer.apply(snap) else snap, anonymize, out)
    }

    fun clearExport() {
        _export.value = null
    }

    private fun exportTo(uri: Uri, write: (ScanSnapshot, java.io.OutputStream) -> Unit) {
        val snap = state.value.snapshot?.let { s -> s.copy(findings = state.value.assessment?.findings ?: s.findings) } ?: return
        viewModelScope.launch {
            _export.value = try {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { write(snap, it) } ?: error("no se pudo abrir el fichero")
                }
                ExportResult.Done
            } catch (e: Exception) {
                ExportResult.Failed(e.message ?: e::class.simpleName.orEmpty())
            }
        }
    }

    private companion object {
        const val GENERATOR = "WGnetAudit"
    }
}

/** Escaneo completado inmediatamente anterior de la misma red. */
internal suspend fun ScanHistory.previousCompleted(current: SessionSummary): Long? =
    sessions(current.networkKey).first()
        .firstOrNull { it.status == SessionStatus.COMPLETED && it.startedAtMillis < current.startedAtMillis }?.id

data class CompareUiState(val before: SessionSummary? = null, val after: SessionSummary? = null, val diff: ScanDiff? = null, val loading: Boolean = true)

@HiltViewModel
class CompareViewModel @Inject constructor(savedStateHandle: SavedStateHandle, history: ScanHistory) : ViewModel() {
    private val route = savedStateHandle.toRoute<CompareRoute>()
    private val _state = MutableStateFlow(CompareUiState())
    val state: StateFlow<CompareUiState> = _state.asStateFlow()

    init {
        viewModelScope.launch {
            val before = history.snapshot(route.beforeId)
            val after = history.snapshot(route.afterId)
            _state.value = CompareUiState(
                before = history.summary(route.beforeId),
                after = history.summary(route.afterId),
                diff = if (before != null && after != null) ScanDiff.compute(before, after) else null,
                loading = false,
            )
        }
    }
}

@HiltViewModel
class InventoryViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val inventory: DeviceInventory,
    private val wol: com.wgnetaudit.feature.scan.WakeOnLanSender,
) : ViewModel() {
    private val networkKey = savedStateHandle.toRoute<InventoryRoute>().networkKey
    val devices: StateFlow<List<KnownDevice>?> = inventory.devices(networkKey).stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    fun rename(identity: String, label: String) {
        viewModelScope.launch { inventory.setLabel(networkKey, identity, label) }
    }

    fun setTrusted(identity: String, trusted: Boolean) {
        viewModelScope.launch { inventory.setTrusted(networkKey, identity, trusted) }
    }

    /** Guarda la MAC escrita y envía Wake-on-LAN (FR-INT-22). */
    fun wake(identity: String, mac: String, onResult: (com.wgnetaudit.feature.scan.WakeResult) -> Unit) {
        viewModelScope.launch {
            com.wgnetaudit.interact.wol.WakeOnLan.parseMac(mac)?.let { inventory.setMac(networkKey, identity, it) }
            onResult(wol.wake(mac))
        }
    }
}
