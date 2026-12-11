// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Remove
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RangeSlider
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.network.NetworkState
import com.wgnetaudit.core.model.network.ScanSegments
import com.wgnetaudit.net.platform.NetworkInfoSource
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.roundToInt

/** Segmentos elegidos para cada subred grande, en memoria mientras la app está abierta (FR-NET-02). */
@Singleton
class SegmentSelectionStore @Inject constructor() {
    private val selections = MutableStateFlow<Map<Ipv4Cidr, ScanSegments>>(emptyMap())
    val all: StateFlow<Map<Ipv4Cidr, ScanSegments>> = selections

    fun get(subnet: Ipv4Cidr): ScanSegments? = selections.value[subnet]

    fun set(subnet: Ipv4Cidr, segments: ScanSegments) {
        selections.value = selections.value + (subnet to segments)
    }
}

/** Estado del selector: subred, segmento del teléfono y tramo elegido (aún sin guardar). */
data class SegmentPickerState(val subnet: Ipv4Cidr, val self: Ipv4Address, val selection: ScanSegments) {
    val count: Int get() = ScanSegments.count(subnet)
    val selfIndex: Int get() = ScanSegments.indexOf(subnet, self)
}

@HiltViewModel
class SegmentPickerViewModel @Inject constructor(
    networkInfoSource: NetworkInfoSource,
    private val store: SegmentSelectionStore,
) : ViewModel() {
    private val draft = MutableStateFlow<ScanSegments?>(null)

    val state: StateFlow<SegmentPickerState?> = combine(networkInfoSource.observe(), draft) { net, edited ->
        val link = (net as? NetworkState.Wifi)?.link ?: return@combine null
        val subnet = link.subnet ?: return@combine null
        val self = link.ipv4?.takeIf { it in subnet } ?: return@combine null
        if (ScanSegments.count(subnet) <= 1) return@combine null
        SegmentPickerState(subnet, self, edited ?: store.get(subnet) ?: ScanSegments.around(subnet, self))
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), null)

    fun select(segments: ScanSegments) {
        draft.value = segments
    }

    fun save() {
        val s = state.value ?: return
        store.set(s.subnet, s.selection)
    }

    private companion object {
        const val STOP_TIMEOUT_MS = 5_000L
    }
}

/**
 * Ajusta un tramo nuevo a los límites: dentro de la subred y con [ScanSegments.MAX] segmentos como mucho.
 * Si se pasa, se mueve el extremo que el usuario no está arrastrando.
 */
internal fun clampSegments(start: Int, end: Int, previous: ScanSegments, count: Int): ScanSegments {
    var first = start.coerceIn(0, count - 1)
    var last = end.coerceIn(first, count - 1)
    if (last - first + 1 > ScanSegments.MAX) {
        if (first != previous.first) last = first + ScanSegments.MAX - 1 else first = last - ScanSegments.MAX + 1
    }
    return ScanSegments(first, last)
}

@Composable
internal fun SegmentPickerRoute(onBack: () -> Unit, viewModel: SegmentPickerViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    SegmentPickerScreen(
        state = state,
        onBack = onBack,
        onSelect = viewModel::select,
        onSave = {
            viewModel.save()
            onBack()
        },
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SegmentPickerScreen(state: SegmentPickerState?, onBack: () -> Unit, onSelect: (ScanSegments) -> Unit, onSave: () -> Unit) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.segments_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.segments_back))
                    }
                },
            )
        },
    ) { padding ->
        if (state == null) {
            Text(stringResource(R.string.segments_unavailable), modifier = Modifier.padding(padding).padding(16.dp))
            return@Scaffold
        }
        val sel = state.selection
        val count = state.count
        fun update(first: Int, last: Int) = onSelect(clampSegments(first, last, sel, count))
        Column(
            Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(stringResource(R.string.segments_intro, state.subnet.toString(), count, ScanSegments.MAX), style = MaterialTheme.typography.bodyMedium)
            Text(
                stringResource(R.string.segments_self, ScanSegments.segment(state.subnet, state.selfIndex).toString()),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val range = sel.range(state.subnet)
            val rangeLabel = stringResource(R.string.segments_range, range.first.toString(), range.last.toString())
            RangeSlider(
                value = sel.first.toFloat()..sel.last.toFloat(),
                onValueChange = { r -> update(r.start.roundToInt(), r.endInclusive.roundToInt()) },
                valueRange = 0f..(count - 1).toFloat(),
                steps = if (count <= MAX_STEPPED) count - 2 else 0,
                modifier = Modifier.fillMaxWidth().semantics { contentDescription = rangeLabel },
            )
            EdgeAdjuster(
                label = stringResource(R.string.segments_from),
                value = ScanSegments.segment(state.subnet, sel.first).network.toString(),
                onMinus = { update(sel.first - 1, sel.last) },
                onPlus = { update(sel.first + 1, sel.last) },
            )
            EdgeAdjuster(
                label = stringResource(R.string.segments_to),
                value = ScanSegments.segment(state.subnet, sel.last).broadcast.toString(),
                onMinus = { update(sel.first, sel.last - 1) },
                onPlus = { update(sel.first, sel.last + 1) },
            )
            Text(stringResource(R.string.segments_summary, sel.size, range.hostCount), style = MaterialTheme.typography.titleSmall)
            if (state.selfIndex !in sel.first..sel.last) {
                Text(stringResource(R.string.segments_self_excluded), style = MaterialTheme.typography.bodySmall)
            }
            if (sel.size > SLOW_SEGMENTS) {
                Text(stringResource(R.string.segments_slow), style = MaterialTheme.typography.bodySmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { onSelect(ScanSegments.around(state.subnet, state.self)) }) {
                    Text(stringResource(R.string.segments_only_mine))
                }
                Button(onClick = onSave) { Text(stringResource(R.string.segments_save)) }
            }
        }
    }
}

@Composable
private fun EdgeAdjuster(label: String, value: String, onMinus: () -> Unit, onPlus: () -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, style = MaterialTheme.typography.bodyLarge, fontFamily = FontFamily.Monospace)
        }
        IconButton(onClick = onMinus) { Icon(Icons.Outlined.Remove, contentDescription = stringResource(R.string.segments_minus, label)) }
        IconButton(onClick = onPlus) { Icon(Icons.Outlined.Add, contentDescription = stringResource(R.string.segments_plus, label)) }
    }
}

private const val MAX_STEPPED = 256
private const val SLOW_SEGMENTS = 4
