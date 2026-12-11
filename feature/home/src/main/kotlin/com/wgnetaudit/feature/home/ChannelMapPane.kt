// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.wgnetaudit.core.ui.component.SectionCard
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BarChart

/** Pestaña de canales de la pantalla de redes cercanas (FR-WIFI-08). */
internal fun LazyListScope.channelMapItems(report: ChannelReport?) {
    if (report == null || report.isEmpty) {
        item { Text(stringResource(R.string.channels_empty), style = MaterialTheme.typography.bodyMedium) }
        return
    }
    item { BandCard(stringResource(R.string.channels_band_24), report.band24) }
    item { BandCard(stringResource(R.string.channels_band_5), report.band5) }
    item {
        Text(
            stringResource(R.string.channels_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 8.dp),
        )
    }
}

@Composable
private fun BandCard(title: String, band: BandChannels) {
    SectionCard(title, icon = Icons.Outlined.BarChart) {
        val current = band.current
        val recommended = band.recommended
        val summary = when {
            current != null && band.keepCurrent -> stringResource(R.string.channels_keep, current)
            current != null && recommended != null -> stringResource(R.string.channels_change, current, recommended)
            recommended != null -> stringResource(R.string.channels_recommended, recommended)
            else -> null
        }
        summary?.let { Text(it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(bottom = 8.dp)) }
        val max = band.channels.maxOfOrNull { it.load }?.takeIf { it > 0 } ?: 1.0
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            band.channels.forEach { ChannelBar(it, max, isCurrent = it.channel == current, isRecommended = it.channel == recommended) }
        }
    }
}

@Composable
private fun ChannelBar(c: ChannelLoad, max: Double, isCurrent: Boolean, isRecommended: Boolean) {
    val color = when {
        isRecommended -> MaterialTheme.colorScheme.primary
        isCurrent -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.outline
    }
    val count = pluralStringResource(R.plurals.channels_networks, c.networks, c.networks)
    val tags = listOfNotNull(
        stringResource(R.string.channels_tag_current).takeIf { isCurrent },
        stringResource(R.string.channels_tag_recommended).takeIf { isRecommended },
    )
    val description = stringResource(R.string.channels_bar_description, c.channel, count) + tags.joinToString("") { ", $it" }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().semantics(mergeDescendants = true) { contentDescription = description },
    ) {
        Text(
            c.channel.toString(),
            style = MaterialTheme.typography.labelMedium,
            fontWeight = if (isCurrent || isRecommended) FontWeight.Bold else FontWeight.Normal,
            modifier = Modifier.width(36.dp),
        )
        Box(Modifier.weight(1f).height(14.dp)) {
            val fraction = (c.load / max).toFloat().coerceIn(0.02f, 1f)
            Box(Modifier.fillMaxHeight().fillMaxWidth(fraction).background(color, RoundedCornerShape(4.dp)))
        }
        Text(
            (if (c.networks > 0) c.networks.toString() else "–") + tags.joinToString("") { " · $it" },
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(start = 8.dp).width(110.dp),
        )
    }
}
