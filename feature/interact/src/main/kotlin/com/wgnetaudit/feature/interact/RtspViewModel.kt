// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.wgnetaudit.interact.rtsp.Credentials
import com.wgnetaudit.interact.rtsp.RtspClient
import com.wgnetaudit.interact.rtsp.RtspPathResult
import com.wgnetaudit.interact.rtsp.Sdp
import com.wgnetaudit.interact.rtsp.SdpSession
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import javax.inject.Inject

/** Respuesta a `OPTIONS` + `DESCRIBE` de una ruta. */
data class RtspDescription(
    val path: String,
    val server: String?,
    val methods: List<String>,
    val status: Int,
    val reason: String,
    val authScheme: String?,
    val sdp: SdpSession?,
)

data class RtspUiState(
    val busy: Boolean = false,
    val error: Throwable? = null,
    val description: RtspDescription? = null,
    val probe: List<RtspPathResult>? = null,
    val probeProgress: Pair<Int, Int>? = null,
    /** URL que se está reproduciendo (con credenciales); nunca se muestra en pantalla. */
    val playing: String? = null,
    val playingPath: String? = null,
)

/** Consulta RTSP de la pantalla (FR-INT-04). Las credenciales no se guardan (FR-INT-06). */
@HiltViewModel
class RtspViewModel @Inject constructor(savedStateHandle: SavedStateHandle) : ViewModel() {
    val target: Target = savedStateHandle.target<RtspRoute>({ it.ip }, { it.port })
    val initialPath: String = savedStateHandle.toRoute<RtspRoute>().path ?: "/"

    private val _state = MutableStateFlow(RtspUiState())
    val state: StateFlow<RtspUiState> = _state
    private var job: Job? = null

    fun describe(path: String, user: String, password: String) = launch {
        val credentials = credentials(user, password)
        RtspClient(target.host, target.port).use { client ->
            val options = runCatching { client.options(path) }.getOrNull()
            val response = client.describe(path, credentials)
            val description = RtspDescription(
                path = RtspClient.normalize(path),
                server = (response.header("server") ?: options?.header("server"))?.take(MAX_TEXT),
                methods = options?.header("public")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
                status = response.status,
                reason = response.reason.take(MAX_TEXT),
                authScheme = response.headers["www-authenticate"]?.firstOrNull()?.substringBefore(' ')?.take(MAX_TEXT),
                sdp = if (response.status == RtspClient.OK) Sdp.parse(response.body) else null,
            )
            _state.update { it.copy(description = description) }
        }
    }

    fun probe(user: String, password: String) = launch {
        val credentials = credentials(user, password)
        val total = RtspClient.COMMON_PATHS.size
        val context = currentCoroutineContext()
        RtspClient(target.host, target.port).use { client ->
            val results = client.probe(credentials = credentials) { i ->
                context.ensureActive()
                _state.update { it.copy(probeProgress = i + 1 to total) }
            }
            _state.update { it.copy(probe = results) }
        }
        _state.update { it.copy(probeProgress = null) }
    }

    fun play(path: String, user: String, password: String) {
        val url = runCatching { RtspClient.playbackUrl(target.host, target.port, path, credentials(user, password)) }
            .getOrElse { e -> return _state.update { it.copy(error = e) } }
        _state.update { it.copy(playing = url, playingPath = RtspClient.normalize(path)) }
    }

    fun stop() = _state.update { it.copy(playing = null, playingPath = null) }

    fun cancel() {
        job?.cancel()
        _state.update { it.copy(busy = false, probeProgress = null) }
    }

    private fun credentials(user: String, password: String) = user.trim().takeIf { it.isNotEmpty() }?.let { Credentials(it, password) }

    private fun launch(block: suspend () -> Unit) {
        job?.cancel()
        job = viewModelScope.launch(Dispatchers.IO) {
            _state.update { it.copy(busy = true, error = null) }
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                if (isActive) _state.update { it.copy(error = e) }
            } catch (e: IllegalArgumentException) {
                _state.update { it.copy(error = e) }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    private companion object {
        const val MAX_TEXT = 120
    }
}
