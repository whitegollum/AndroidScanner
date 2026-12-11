// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.interact.onvif.OnvifClient
import com.wgnetaudit.interact.onvif.OnvifReport
import com.wgnetaudit.interact.rtsp.Credentials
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

data class OnvifUiState(
    val busy: Boolean = false,
    val step: OnvifClient.Step? = null,
    val error: Throwable? = null,
    val report: OnvifReport? = null,
    /** La última consulta se hizo con credenciales. */
    val withCredentials: Boolean = false,
)

/** Consulta ONVIF de solo lectura (FR-INT-09). Las credenciales no se guardan. */
@HiltViewModel
class OnvifViewModel @Inject constructor(savedStateHandle: SavedStateHandle) : ViewModel() {
    val target: Target = savedStateHandle.target<OnvifRoute>({ it.ip }, { it.port })

    private val _state = MutableStateFlow(OnvifUiState())
    val state: StateFlow<OnvifUiState> = _state
    private var job: Job? = null

    fun inspect(user: String, password: String) {
        job?.cancel()
        job = viewModelScope.launch(Dispatchers.IO) {
            val credentials = user.trim().takeIf { it.isNotEmpty() }?.let { Credentials(it, password) }
            _state.update { it.copy(busy = true, error = null, report = null, withCredentials = credentials != null) }
            try {
                val report = OnvifClient(target.host, target.port).inspect(credentials) { step -> _state.update { it.copy(step = step) } }
                _state.update { it.copy(report = report) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                _state.update { it.copy(error = e) }
            } catch (e: IllegalArgumentException) {
                _state.update { it.copy(error = e) }
            } finally {
                _state.update { it.copy(busy = false, step = null) }
            }
        }
    }

    fun cancel() {
        job?.cancel()
        _state.update { it.copy(busy = false, step = null) }
    }
}
