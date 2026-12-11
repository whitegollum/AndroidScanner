// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.interact.upnp.IgdClient
import com.wgnetaudit.interact.upnp.IgdReport
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.IOException
import javax.inject.Inject

data class IgdUiState(
    val busy: Boolean = false,
    /** Redirecciones leídas hasta ahora. */
    val progress: Int? = null,
    val error: Throwable? = null,
    val report: IgdReport? = null,
    /** Se consultó y ningún IGD respondió. */
    val notFound: Boolean = false,
)

/** Consulta UPnP IGD de solo lectura (FR-INT-07); arranca sola al abrir la pantalla. */
@HiltViewModel
class IgdViewModel @Inject constructor(savedStateHandle: SavedStateHandle) : ViewModel() {
    val target: Target = savedStateHandle.target<IgdRoute>({ it.ip }, { it.port })

    private val _state = MutableStateFlow(IgdUiState())
    val state: StateFlow<IgdUiState> = _state
    private var job: Job? = null

    init {
        refresh()
    }

    fun refresh() {
        job?.cancel()
        job = viewModelScope.launch(Dispatchers.IO) {
            _state.value = IgdUiState(busy = true, progress = 0)
            try {
                val report = IgdClient(target.host).inspect { n -> _state.update { it.copy(progress = n) } }
                _state.update { it.copy(report = report, notFound = report == null) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                _state.update { it.copy(error = e) }
            } catch (e: IllegalArgumentException) {
                _state.update { it.copy(error = e) }
            } finally {
                _state.update { it.copy(busy = false, progress = null) }
            }
        }
    }
}
