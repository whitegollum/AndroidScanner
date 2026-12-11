// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import android.content.Context
import android.net.Uri
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.ftp.FtpClient
import com.wgnetaudit.interact.ftp.FtpEntry
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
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
import javax.inject.Inject

data class FtpPreview(val name: String, val text: String?, val tooLarge: Boolean = false)

data class FtpDownload(val name: String, val bytes: Long, val total: Long?, val done: Boolean = false, val error: Throwable? = null)

data class FtpUiState(
    val connected: Boolean = false,
    val busy: Boolean = false,
    val banner: String? = null,
    val system: String? = null,
    val path: String = "/",
    val entries: List<FtpEntry> = emptyList(),
    val error: Throwable? = null,
    val preview: FtpPreview? = null,
    val download: FtpDownload? = null,
)

/**
 * Cliente FTP de la pantalla (FR-INT-03). Las credenciales se guardan solo en memoria mientras la
 * pantalla existe, para poder reconectar tras cancelar una descarga (FR-INT-06).
 */
@HiltViewModel
class FtpViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    @param:ApplicationContext private val context: Context,
) : ViewModel() {
    val target: Target = savedStateHandle.target<FtpRoute>({ it.ip }, { it.port })

    private val _state = MutableStateFlow(FtpUiState())
    val state: StateFlow<FtpUiState> = _state

    private val lock = Mutex()
    private var client: FtpClient? = null
    private var credentials: Pair<String, String>? = null
    private var downloadJob: Job? = null

    fun connect(user: String, password: String) {
        credentials = user to password
        perform {
            openSession()
            _state.update { it.copy(connected = true) }
            listCurrent()
        }
    }

    fun open(entry: FtpEntry) {
        when (entry.type) {
            FtpEntry.Type.DIRECTORY, FtpEntry.Type.LINK -> changeDirectory(entry.name)
            else -> preview(entry)
        }
    }

    fun up() = changeDirectory("..")

    fun refresh() = perform { listCurrent() }

    fun dismissPreview() = _state.update { it.copy(preview = null) }

    fun dismissDownload() = _state.update { it.copy(download = null) }

    fun disconnect() {
        viewModelScope.launch(Dispatchers.IO) { lock.withLock { closeClient(quit = true) } }
        credentials = null
        _state.value = FtpUiState()
    }

    /** Descarga [entry] en el documento que el usuario ha elegido con el selector del sistema. */
    fun download(entry: FtpEntry, uri: Uri) {
        _state.update { it.copy(download = FtpDownload(entry.name, 0, entry.size)) }
        downloadJob = viewModelScope.launch(Dispatchers.IO) {
            lock.withLock {
                try {
                    val ftp = client ?: openSession()
                    val out = context.contentResolver.openOutputStream(uri) ?: throw IOException("No se puede escribir el fichero")
                    out.use {
                        ftp.retrieve(entry.name, it) { bytes -> _state.update { s -> s.copy(download = s.download?.copy(bytes = bytes)) } }
                    }
                    _state.update { s -> s.copy(download = s.download?.copy(done = true)) }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IOException) {
                    closeClient()
                    _state.update { s -> s.copy(download = s.download?.copy(error = e)) }
                }
            }
        }
    }

    /** Cancela la descarga cerrando la conexión; la siguiente operación reconecta. */
    fun cancelDownload() {
        client?.close()
        downloadJob?.cancel()
        _state.update { it.copy(download = null) }
    }

    override fun onCleared() {
        client?.close()
    }

    private fun changeDirectory(name: String) = perform {
        val ftp = client ?: openSession()
        ftp.changeDirectory(name)
        listCurrent()
    }

    private fun preview(entry: FtpEntry) {
        val size = entry.size
        if (size != null && size > MAX_PREVIEW) {
            _state.update { it.copy(preview = FtpPreview(entry.name, null, tooLarge = true)) }
            return
        }
        perform {
            val ftp = client ?: openSession()
            val buf = ByteArrayOutputStream()
            try {
                ftp.retrieve(entry.name, buf, MAX_PREVIEW)
                _state.update { it.copy(preview = FtpPreview(entry.name, textOrNull(buf.toByteArray()))) }
            } catch (_: ProtocolException) {
                closeClient()
                _state.update { it.copy(preview = FtpPreview(entry.name, null, tooLarge = true)) }
            }
        }
    }

    /** Ejecuta una operación en segundo plano, una cada vez, con progreso y errores en el estado. */
    private fun perform(block: suspend () -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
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

    /** Abre la sesión y vuelve a la carpeta en la que estaba el usuario (si la había). */
    private fun openSession(): FtpClient {
        val (user, password) = credentials ?: throw IOException("Sin sesión")
        closeClient()
        val ftp = FtpClient(target.host, target.port)
        try {
            ftp.connect()
            ftp.login(user, password)
            val previous = _state.value.path
            if (_state.value.connected && previous != ftp.currentPath) runCatching { ftp.changeDirectory(previous) }
        } catch (e: IOException) {
            ftp.close()
            throw e
        }
        client = ftp
        _state.update { it.copy(banner = ftp.banner, system = ftp.system, path = ftp.currentPath) }
        return ftp
    }

    private fun listCurrent() {
        val ftp = client ?: openSession()
        val entries = ftp.list()
        _state.update { it.copy(path = ftp.currentPath, entries = entries) }
    }

    private fun closeClient(quit: Boolean = false) {
        client?.let { if (quit) it.quit() else it.close() }
        client = null
    }

    companion object {
        const val MAX_PREVIEW = 64L * 1024

        /** Devuelve el texto si parece texto (UTF-8 sin caracteres de control raros); si no, null. */
        fun textOrNull(bytes: ByteArray): String? {
            val text = bytes.toString(Charsets.UTF_8)
            val control = text.count { it.isISOControl() && it != '\n' && it != '\r' && it != '\t' }
            val replacement = text.count { it == '�' }
            return text.takeIf { control + replacement <= text.length / 50 }
        }
    }
}
