// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.shell.RawTcpClient
import com.wgnetaudit.interact.shell.ShellSession
import com.wgnetaudit.interact.shell.SshClient
import com.wgnetaudit.interact.shell.SshHostKey
import com.wgnetaudit.interact.shell.TelnetClient
import com.wgnetaudit.interact.shell.TerminalBuffer
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import javax.inject.Inject

/** Protocolo del terminal de línea: Telnet y SSH (FR-INT-17) o TCP sin protocolo (FR-INT-21). */
enum class TerminalProtocol { TELNET, SSH, TCP }

/** Terminal de línea (FR-INT-17, FR-INT-21). [protocol] es el nombre de un [TerminalProtocol]. */
@Serializable
data class TerminalRoute(val ip: String, val port: Int, val protocol: String)

enum class TerminalPhase { IDLE, CONNECTING, CONFIRM_KEY, CONNECTED, CLOSED }

data class TerminalState(
    val phase: TerminalPhase = TerminalPhase.IDLE,
    val output: String = "",
    /** Clave del servidor SSH pendiente de aceptar. */
    val hostKey: SshHostKey? = null,
    val error: Throwable? = null,
    val lastCommand: String? = null,
    /** Fin de línea en el terminal TCP: `CRLF` (por defecto) o `LF`. */
    val crlf: Boolean = true,
)

/**
 * Abre la sesión; [approve] puede bloquear el hilo de conexión hasta que el usuario decida. [crlf] da el fin
 * de línea vigente (solo TCP).
 */
fun interface ShellOpener {
    fun open(target: Target, user: String, password: String, approve: (SshHostKey) -> Boolean, crlf: () -> Boolean): ShellSession
}

@HiltViewModel
class TerminalViewModel(
    val target: Target,
    val protocol: TerminalProtocol,
    private val opener: ShellOpener,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {

    @Inject
    constructor(h: SavedStateHandle) : this(h.toRoute<TerminalRoute>(), h)

    private constructor(route: TerminalRoute, @Suppress("UNUSED_PARAMETER") h: SavedStateHandle) : this(
        Target(Ipv4Address.parse(route.ip), route.port),
        TerminalProtocol.valueOf(route.protocol),
        when (TerminalProtocol.valueOf(route.protocol)) {
            TerminalProtocol.SSH -> ShellOpener { t, user, password, approve, _ -> SshClient().connect(t.host, t.port, user, password, approve) }
            TerminalProtocol.TELNET -> ShellOpener { t, _, _, _, _ -> TelnetClient().connect(t.host, t.port) }
            TerminalProtocol.TCP -> ShellOpener { t, _, _, _, crlf -> RawTcpClient().connect(t.host, t.port, crlf) }
        },
    )

    val ssh: Boolean get() = protocol == TerminalProtocol.SSH

    private val _state = MutableStateFlow(TerminalState())
    val state: StateFlow<TerminalState> = _state

    private val buffer = TerminalBuffer()
    /** Los envíos salen de uno en uno y en orden. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private val writer = io.limitedParallelism(1)
    @Volatile private var session: ShellSession? = null
    @Volatile private var pendingKey: CompletableDeferred<Boolean>? = null

    /** Las credenciales solo se usan para esta conexión y no se guardan (FR-INT-06). */
    fun connect(user: String = "", password: String = "") {
        if (_state.value.phase == TerminalPhase.CONNECTING || _state.value.phase == TerminalPhase.CONNECTED) return
        _state.update { it.copy(phase = TerminalPhase.CONNECTING, error = null) }
        viewModelScope.launch(io) {
            val opened = try {
                opener.open(target, user, password, ::askHostKey) { _state.value.crlf }
            } catch (e: Exception) {
                _state.update { it.copy(phase = TerminalPhase.IDLE, hostKey = null, error = e) }
                return@launch
            }
            session = opened
            _state.update { it.copy(phase = TerminalPhase.CONNECTED, hostKey = null) }
            try {
                while (true) {
                    val text = opened.read() ?: break
                    append(text)
                }
            } catch (_: Exception) {
                // La conexión se cortó o se cerró desde la app.
            }
            opened.closeQuietly()
            if (session === opened) session = null
            _state.update { it.copy(phase = TerminalPhase.CLOSED) }
        }
    }

    private fun askHostKey(key: SshHostKey): Boolean {
        val answer = CompletableDeferred<Boolean>()
        pendingKey = answer
        _state.update { it.copy(phase = TerminalPhase.CONFIRM_KEY, hostKey = key) }
        return runBlocking { answer.await() }.also { pendingKey = null }
    }

    fun answerHostKey(accept: Boolean) {
        _state.update { it.copy(phase = TerminalPhase.CONNECTING, hostKey = null) }
        pendingKey?.complete(accept)
    }

    /** [hidden]: entrada oculta (contraseña), que nunca se repite en la salida ni se recuerda. */
    fun send(line: String, hidden: Boolean = false) {
        val s = session ?: return
        if (s.localEcho && !hidden) append(line + "\n")
        if (!hidden) _state.update { it.copy(lastCommand = line) }
        write { s.send(line) }
    }

    fun control(code: Int) {
        val s = session ?: return
        write { s.sendControl(code) }
    }

    /** Vuelve al formulario tras cerrarse la sesión; conserva la salida anterior. */
    fun reset() {
        if (_state.value.phase == TerminalPhase.CLOSED) _state.update { it.copy(phase = TerminalPhase.IDLE, error = null) }
    }

    /** Cambia el fin de línea del terminal TCP; vale también durante la sesión. */
    fun setCrlf(crlf: Boolean) = _state.update { it.copy(crlf = crlf) }

    fun disconnect() {
        session?.closeQuietly()
    }

    private fun write(action: () -> Unit) {
        viewModelScope.launch(writer) {
            try {
                action()
            } catch (e: Exception) {
                _state.update { it.copy(error = e) }
            }
        }
    }

    private fun append(text: String) {
        val all = synchronized(buffer) { buffer.append(text) }
        _state.update { it.copy(output = all) }
    }

    override fun onCleared() {
        pendingKey?.complete(false)
        session?.closeQuietly()
    }

    private fun ShellSession.closeQuietly() = runCatching { close() }
}
