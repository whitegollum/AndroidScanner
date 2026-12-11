// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.interact.snmp.SnmpBer
import com.wgnetaudit.interact.snmp.SnmpClient
import com.wgnetaudit.interact.snmp.SnmpMib
import com.wgnetaudit.interact.snmp.VarBind
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.IOException
import javax.inject.Inject

/** Un valor ya formateado para mostrarlo. */
data class SnmpRow(val name: String, val oid: String, val value: String)

data class SnmpWalk(val root: String, val rows: List<SnmpRow>, val truncated: Boolean)

data class SnmpUiState(
    val busy: Boolean = false,
    val progress: Int? = null,
    val error: Throwable? = null,
    val system: List<SnmpRow>? = null,
    val walk: SnmpWalk? = null,
)

/** Consultas SNMP de solo lectura de la pantalla (FR-INT-05). */
@HiltViewModel
class SnmpViewModel @Inject constructor(savedStateHandle: SavedStateHandle) : ViewModel() {
    val target: Target = savedStateHandle.target<SnmpRoute>({ it.ip }, { it.port })

    private val _state = MutableStateFlow(SnmpUiState())
    val state: StateFlow<SnmpUiState> = _state
    private var job: Job? = null

    fun readSystem(v2c: Boolean, community: String) = launch {
        val values = client(v2c, community).get(SnmpMib.SYSTEM_OIDS)
        _state.update { it.copy(system = values.filterNot { v -> v.value.isException }.map(::row)) }
    }

    fun walk(v2c: Boolean, community: String, oid: String) = launch {
        val root = SnmpBer.parseOid(oid).joinToString(".")
        val context = currentCoroutineContext()
        _state.update { it.copy(walk = null, progress = 0) }
        val result = client(v2c, community).walk(root) { n ->
            context.ensureActive()
            _state.update { it.copy(progress = n) }
        }
        _state.update { it.copy(walk = SnmpWalk(root, result.values.map(::row), result.truncated), progress = null) }
    }

    fun cancel() {
        job?.cancel()
        _state.update { it.copy(busy = false, progress = null) }
    }

    private fun client(v2c: Boolean, community: String) = SnmpClient(
        target.host,
        target.port,
        version = if (v2c) SnmpBer.VERSION_2C else SnmpBer.VERSION_1,
        community = community,
    )

    private fun row(vb: VarBind) = SnmpRow(SnmpMib.name(vb.oid), vb.oid, vb.value.display())

    private fun launch(block: suspend () -> Unit) {
        job?.cancel()
        job = viewModelScope.launch(Dispatchers.IO) {
            _state.update { it.copy(busy = true, error = null) }
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                _state.update { it.copy(error = e, progress = null) }
            } catch (e: IllegalArgumentException) {
                _state.update { it.copy(error = e, progress = null) }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }
}
