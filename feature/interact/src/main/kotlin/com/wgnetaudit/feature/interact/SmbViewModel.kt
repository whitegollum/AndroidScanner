// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import android.content.Context
import android.net.Uri
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.interact.smb.SmbBrowser
import com.wgnetaudit.interact.smb.SmbCredentials
import com.wgnetaudit.interact.smb.SmbEntry
import com.wgnetaudit.interact.smb.SmbServerInfo
import com.wgnetaudit.interact.smb.SmbShare
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import javax.inject.Inject

/** Operaciones de SMB que usa la pantalla; se sustituye en los tests. */
interface SmbSession : java.io.Closeable {
    fun connect(credentials: SmbCredentials): SmbServerInfo
    fun shares(): List<SmbShare>
    fun list(share: String, path: String): List<SmbEntry>
    fun read(share: String, path: String, out: OutputStream, max: Long = Long.MAX_VALUE, onProgress: (Long) -> Unit = {}): Long
}

private class RealSmbSession(target: Target) : SmbSession {
    private val browser = SmbBrowser(target.host, target.port)
    override fun connect(credentials: SmbCredentials) = browser.connect(credentials)
    override fun shares() = browser.shares()
    override fun list(share: String, path: String) = browser.list(share, path)
    override fun read(share: String, path: String, out: OutputStream, max: Long, onProgress: (Long) -> Unit) = browser.read(share, path, out, max, onProgress)
    override fun close() = browser.close()
}

data class SmbUiState(
    val connected: Boolean = false,
    val busy: Boolean = false,
    val server: SmbServerInfo? = null,
    val guest: Boolean = false,
    val shares: List<SmbShare> = emptyList(),
    /** Recurso abierto; nulo = lista de recursos. */
    val share: String? = null,
    /** Ruta dentro del recurso, con `/`, sin barra inicial. */
    val path: String = "",
    val entries: List<SmbEntry> = emptyList(),
    val error: Throwable? = null,
    val preview: FtpPreview? = null,
    val download: FtpDownload? = null,
)

/**
 * Cliente SMB de la pantalla (FR-INT-23). Solo manual y de solo lectura. Las credenciales viven en memoria
 * mientras existe la pantalla, para reconectar tras cancelar una descarga (FR-INT-06); nunca se reintenta
 * un inicio de sesión fallido.
 */
@HiltViewModel
class SmbViewModel(
    val target: Target,
    private val context: Context?,
    private val sessions: (Target) -> SmbSession,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {

    @Inject
    constructor(savedStateHandle: SavedStateHandle, @ApplicationContext context: Context) :
        this(savedStateHandle.target<SmbRoute>({ it.ip }, { it.port }), context, ::RealSmbSession)

    private val _state = MutableStateFlow(SmbUiState())
    val state: StateFlow<SmbUiState> = _state

    private val lock = Mutex()
    private var session: SmbSession? = null
    private var credentials: SmbCredentials? = null
    private var downloadJob: Job? = null

    fun connect(user: String, password: String, domain: String, guest: Boolean) {
        val creds = if (guest) SmbCredentials.Guest else SmbCredentials.User(user.trim(), password, domain.trim())
        perform {
            open(creds)
            credentials = creds
            val shares = session!!.shares()
            _state.update { it.copy(connected = true, guest = guest, shares = shares, share = null, path = "", entries = emptyList()) }
        }
    }

    fun openShare(share: SmbShare) {
        if (share.type != SmbShare.Type.DISK) return
        perform { list(share.name, "") }
    }

    fun open(entry: SmbEntry) {
        val share = _state.value.share ?: return
        val path = join(_state.value.path, entry.name)
        if (entry.directory) perform { list(share, path) } else preview(share, path, entry)
    }

    /** Sube una carpeta; desde la raíz del recurso vuelve a la lista de recursos. */
    fun up() {
        val share = _state.value.share ?: return
        val path = _state.value.path
        if (path.isEmpty()) {
            _state.update { it.copy(share = null, entries = emptyList(), error = null) }
        } else {
            perform { list(share, path.substringBeforeLast('/', "")) }
        }
    }

    fun refresh() {
        val share = _state.value.share
        perform {
            if (share == null) {
                val shares = current().shares()
                _state.update { it.copy(shares = shares) }
            } else {
                list(share, _state.value.path)
            }
        }
    }

    fun dismissPreview() = _state.update { it.copy(preview = null) }

    fun dismissDownload() = _state.update { it.copy(download = null) }

    fun disconnect() {
        viewModelScope.launch(io) { lock.withLock { closeSession() } }
        credentials = null
        _state.value = SmbUiState()
    }

    fun download(entry: SmbEntry, uri: Uri) {
        val share = _state.value.share ?: return
        val path = join(_state.value.path, entry.name)
        val ctx = context ?: return
        _state.update { it.copy(download = FtpDownload(entry.name, 0, entry.size)) }
        downloadJob = viewModelScope.launch(io) {
            lock.withLock {
                try {
                    val out = ctx.contentResolver.openOutputStream(uri) ?: throw IOException("No se puede escribir el fichero")
                    out.use { current().read(share, path, it) { bytes -> _state.update { s -> s.copy(download = s.download?.copy(bytes = bytes)) } } }
                    _state.update { s -> s.copy(download = s.download?.copy(done = true)) }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IOException) {
                    closeSession()
                    _state.update { s -> s.copy(download = s.download?.copy(error = e)) }
                }
            }
        }
    }

    /** Cancela cerrando la sesión; la siguiente operación vuelve a entrar con las mismas credenciales. */
    fun cancelDownload() {
        session?.close()
        downloadJob?.cancel()
        _state.update { it.copy(download = null) }
    }

    override fun onCleared() {
        session?.close()
    }

    private fun preview(share: String, path: String, entry: SmbEntry) {
        if (entry.size > FtpViewModel.MAX_PREVIEW) {
            _state.update { it.copy(preview = FtpPreview(entry.name, null, tooLarge = true)) }
            return
        }
        perform {
            val buf = ByteArrayOutputStream()
            current().read(share, path, buf, FtpViewModel.MAX_PREVIEW)
            _state.update { it.copy(preview = FtpPreview(entry.name, FtpViewModel.textOrNull(buf.toByteArray()))) }
        }
    }

    private fun list(share: String, path: String) {
        val entries = current().list(share, path)
        _state.update { it.copy(share = share, path = path, entries = entries) }
    }

    private fun open(creds: SmbCredentials): SmbSession {
        closeSession()
        val s = sessions(target)
        try {
            val info = s.connect(creds)
            _state.update { it.copy(server = info) }
        } catch (e: IOException) {
            s.close()
            throw e
        }
        session = s
        return s
    }

    /** La sesión abierta, o una nueva con las credenciales guardadas (tras cancelar una descarga). */
    private fun current(): SmbSession = session ?: open(credentials ?: throw IOException("Sin sesión"))

    private fun closeSession() {
        session?.close()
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
                } catch (e: IOException) {
                    _state.update { it.copy(error = e) }
                } catch (e: IllegalArgumentException) {
                    _state.update { it.copy(error = e) }
                } finally {
                    _state.update { it.copy(busy = false) }
                }
            }
        }
    }

    private companion object {
        fun join(path: String, name: String) = if (path.isEmpty()) name else "$path/$name"
    }
}
