// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.interact.smb.ExecResult
import com.wgnetaudit.interact.smb.RemoteExecUnavailable
import com.wgnetaudit.interact.smb.ScmException
import com.wgnetaudit.interact.smb.SmbRemoteExec
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.Closeable
import java.io.IOException
import javax.inject.Inject

data class RemoteServerInfo(val dialect: String, val serverName: String?)

/** Sesión de ejecución remota; se sustituye en los tests. */
interface RemoteExecSession : Closeable {
    fun connect(user: String, password: String, domain: String): RemoteServerInfo
    fun run(command: String): ExecResult
}

data class RemoteExecUiState(
    val connected: Boolean = false,
    val busy: Boolean = false,
    val server: RemoteServerInfo? = null,
    /** Comando a la espera de confirmación del usuario (FR-INT-24 §3). */
    val pending: String? = null,
    val history: List<ExecResult> = emptyList(),
    val error: Throwable? = null,
)

/**
 * Ejecución remota de administración (FR-INT-24). Solo manual, con credenciales de administrador que viven
 * en memoria mientras la pantalla existe (FR-INT-06). Cada comando se confirma de forma explícita y crea un
 * servicio temporal que se borra siempre (lo garantiza `RemoteExec`).
 */
@HiltViewModel
class RemoteExecViewModel(
    val target: Target,
    private val sessions: (Target) -> RemoteExecSession,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {

    @Inject
    constructor(savedStateHandle: SavedStateHandle) :
        this(savedStateHandle.target<RemoteExecRoute>({ it.ip }, { it.port }), { RealRemoteExecSession(it) })

    private val _state = MutableStateFlow(RemoteExecUiState())
    val state: StateFlow<RemoteExecUiState> = _state

    private val lock = Mutex()
    private var session: RemoteExecSession? = null

    fun connect(user: String, password: String, domain: String) = perform {
        closeSession()
        val s = sessions(target)
        val info = try {
            s.connect(user.trim(), password, domain.trim())
        } catch (e: Throwable) {
            s.close() // incluye RemoteExecUnavailable (no es IOException)
            throw e
        }
        session = s
        _state.update { it.copy(connected = true, server = info, history = emptyList()) }
    }

    /** Pide confirmación antes de ejecutar (FR-INT-24 §3). */
    fun requestRun(command: String) {
        val trimmed = command.trim()
        if (trimmed.isEmpty() || _state.value.busy) return
        _state.update { it.copy(pending = trimmed, error = null) }
    }

    fun cancelRun() = _state.update { it.copy(pending = null) }

    fun confirmRun() {
        val command = _state.value.pending ?: return
        _state.update { it.copy(pending = null) }
        perform {
            val result = current().run(command)
            _state.update { it.copy(history = it.history + result) }
        }
    }

    fun disconnect() {
        viewModelScope.launch(io) { lock.withLock { closeSession() } }
        _state.value = RemoteExecUiState()
    }

    override fun onCleared() {
        runCatching { session?.close() }
    }

    private fun current(): RemoteExecSession = session ?: throw IOException("Sin sesión")

    private fun closeSession() {
        runCatching { session?.close() }
        session = null
    }

    private fun perform(block: suspend () -> Unit) {
        viewModelScope.launch(io) {
            lock.withLock {
                _state.update { it.copy(busy = true, error = null) }
                try {
                    block()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: ScmException) {
                    // Un error de un comando no tira la sesión; se puede seguir ejecutando.
                    _state.update { it.copy(error = e) }
                } catch (e: IOException) {
                    // Una caída de la conexión obliga a volver a entrar.
                    closeSession()
                    _state.update { it.copy(error = e, connected = false) }
                } catch (e: RemoteExecUnavailable) {
                    closeSession()
                    _state.update { it.copy(error = e, connected = false) }
                } catch (e: IllegalArgumentException) {
                    _state.update { it.copy(error = e) }
                } finally {
                    _state.update { it.copy(busy = false) }
                }
            }
        }
    }
}

/** Implementación real: delega en [SmbRemoteExec] (todo el pegamento de smbj vive en `:interact:clients`). */
private class RealRemoteExecSession(target: Target) : RemoteExecSession {
    private val exec = SmbRemoteExec(target.host, target.port)

    override fun connect(user: String, password: String, domain: String): RemoteServerInfo {
        val info = exec.connect(user, password, domain)
        return RemoteServerInfo(info.dialect, info.serverName)
    }

    override fun run(command: String): ExecResult = exec.run(command)

    override fun close() = exec.close()
}
