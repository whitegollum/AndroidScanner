// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.wgnetaudit.interact.iot.CastClient
import com.wgnetaudit.interact.iot.DeviceInfoReport
import com.wgnetaudit.interact.iot.EsphomeClient
import com.wgnetaudit.interact.iot.EsphomeInfo
import com.wgnetaudit.interact.iot.ShellyClient
import com.wgnetaudit.interact.mdns.MdnsClient
import com.wgnetaudit.interact.mdns.MdnsReport
import com.wgnetaudit.interact.netbios.NetbiosClient
import com.wgnetaudit.interact.netbios.NetbiosReport
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import java.io.IOException
import javax.inject.Inject

@Serializable
data class NetbiosRoute(val ip: String, val port: Int)

@Serializable
data class MdnsRoute(val ip: String, val port: Int, val types: List<String> = emptyList())

@Serializable
data class CastRoute(val ip: String, val port: Int)

@Serializable
data class ShellyRoute(val ip: String, val port: Int)

@Serializable
data class EsphomeRoute(val ip: String, val port: Int)

/** Estado de una consulta de solo lectura que arranca sola al abrir la pantalla. */
data class QueryState<T>(val busy: Boolean = false, val error: Throwable? = null, val result: T? = null, val progress: Float? = null)

/** Base de los clientes de información (FR-INT-10..14): consulta al abrir y con «Volver a consultar». */
abstract class QueryViewModel<T : Any>(val target: Target) : ViewModel() {
    private val _state = MutableStateFlow(QueryState<T>())
    val state: StateFlow<QueryState<T>> = _state
    private var job: Job? = null

    protected abstract fun load(progress: (Float) -> Unit): T

    fun refresh() {
        job?.cancel()
        job = viewModelScope.launch(Dispatchers.IO) {
            _state.value = QueryState(busy = true)
            try {
                val result = load { p -> _state.update { it.copy(progress = p) } }
                _state.update { it.copy(result = result) }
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

@HiltViewModel
class NetbiosViewModel @Inject constructor(h: SavedStateHandle) : QueryViewModel<NetbiosReport>(h.target<NetbiosRoute>({ it.ip }, { it.port })) {
    init { refresh() }

    override fun load(progress: (Float) -> Unit) = NetbiosClient(target.host).query()
}

@HiltViewModel
class MdnsViewModel @Inject constructor(h: SavedStateHandle) : QueryViewModel<MdnsReport>(h.target<MdnsRoute>({ it.ip }, { it.port })) {
    private val types = h.toRoute<MdnsRoute>().types

    init { refresh() }

    override fun load(progress: (Float) -> Unit) = MdnsClient(target.host).inspect(types) { done, total -> progress(done.toFloat() / total) }
}

@HiltViewModel
class CastViewModel @Inject constructor(h: SavedStateHandle) : QueryViewModel<DeviceInfoReport>(h.target<CastRoute>({ it.ip }, { it.port })) {
    init { refresh() }

    override fun load(progress: (Float) -> Unit) = CastClient(target.host, target.port).info()
}

@HiltViewModel
class ShellyViewModel @Inject constructor(h: SavedStateHandle) : QueryViewModel<DeviceInfoReport>(h.target<ShellyRoute>({ it.ip }, { it.port })) {
    init { refresh() }

    override fun load(progress: (Float) -> Unit) = ShellyClient(target.host, target.port).info()
}

@HiltViewModel
class EsphomeViewModel @Inject constructor(h: SavedStateHandle) : QueryViewModel<EsphomeInfo>(h.target<EsphomeRoute>({ it.ip }, { it.port })) {
    init { refresh() }

    override fun load(progress: (Float) -> Unit) = EsphomeClient(target.host, target.port).info()
}
