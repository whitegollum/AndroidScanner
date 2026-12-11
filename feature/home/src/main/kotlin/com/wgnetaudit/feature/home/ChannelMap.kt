// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import com.wgnetaudit.core.model.audit.AccessPoint

/** Ocupación de un canal (FR-WIFI-08). */
data class ChannelLoad(
    val channel: Int,
    /** Suma ponderada por señal (y por solape en 2,4 GHz). */
    val load: Double,
    /** Puntos de acceso cuyo canal es exactamente este. */
    val networks: Int,
)

/** Mapa de una banda: canales, el actual de la red conectada y el recomendado. */
data class BandChannels(
    val channels: List<ChannelLoad>,
    val current: Int?,
    val recommended: Int?,
) {
    /** El canal actual ya es el recomendado o la mejora es pequeña (D-55). */
    val keepCurrent: Boolean
        get() {
            val c = current ?: return false
            val r = recommended ?: return true
            if (c == r) return true
            val cl = channels.firstOrNull { it.channel == c }?.load ?: return false
            val rl = channels.firstOrNull { it.channel == r }?.load ?: return false
            return cl - rl < ChannelMap.MIN_GAIN
        }
}

data class ChannelReport(val band24: BandChannels, val band5: BandChannels) {
    val isEmpty: Boolean get() = band24.channels.all { it.networks == 0 } && band5.channels.all { it.networks == 0 }
}

/** Modelo sencillo de ocupación de canales a partir del escaneo Wi-Fi (FR-WIFI-08, D-55). */
object ChannelMap {
    const val MIN_GAIN = 0.3
    private const val OVERLAP_SPAN = 5.0
    private val CHANNELS_24 = (1..13).toList()
    private val NON_OVERLAPPING_24 = listOf(1, 6, 11)
    private val NON_DFS_5 = listOf(36, 40, 44, 48, 149, 153, 157, 161, 165)

    /** Canal a partir de la frecuencia; nulo fuera de 2,4 y 5 GHz. */
    fun channelOf(frequencyMhz: Int): Int? = when (frequencyMhz) {
        2484 -> 14
        in 2412..2472 -> (frequencyMhz - 2407) / 5
        in 5160..5885 -> (frequencyMhz - 5000) / 5
        else -> null
    }

    fun is24(channel: Int) = channel in 1..14

    /** Peso por señal: 0,1 a −100 dBm o menos, 1 a −30 dBm o más. */
    fun weight(levelDbm: Int): Double = ((levelDbm + 100) / 70.0).coerceIn(0.1, 1.0)

    /**
     * [ownBssids]: puntos de acceso de la red conectada, que no cuentan para la recomendación ni para las
     * barras porque son los que se van a mover. [currentFrequencyMhz]: frecuencia de la conexión actual.
     */
    fun build(accessPoints: List<AccessPoint>, ownBssids: Set<String>, currentFrequencyMhz: Int?): ChannelReport {
        val own = ownBssids.map { it.lowercase() }.toSet()
        val others = accessPoints.filter { it.bssid.lowercase() !in own }.mapNotNull { ap -> channelOf(ap.frequencyMhz)?.let { it to ap } }
        val current = currentFrequencyMhz?.let(::channelOf)

        val aps24 = others.filter { is24(it.first) }
        val channels24 = (CHANNELS_24 + listOfNotNull(14.takeIf { aps24.any { it.first == 14 } })).map { c ->
            ChannelLoad(
                channel = c,
                load = aps24.sumOf { (ch, ap) -> weight(ap.levelDbm) * (1 - kotlin.math.abs(c - ch) / OVERLAP_SPAN).coerceAtLeast(0.0) },
                networks = aps24.count { it.first == c },
            )
        }
        val aps5 = others.filter { !is24(it.first) }
        val used5 = aps5.map { it.first }.toSet()
        val channels5 = (NON_DFS_5 + used5 + listOfNotNull(current?.takeIf { !is24(it) })).distinct().sorted().map { c ->
            val here = aps5.filter { it.first == c }
            ChannelLoad(c, here.sumOf { weight(it.second.levelDbm) }, here.size)
        }
        return ChannelReport(
            band24 = BandChannels(channels24, current?.takeIf(::is24), recommend(channels24, NON_OVERLAPPING_24)),
            band5 = BandChannels(channels5, current?.takeIf { !is24(it) }, recommend(channels5, NON_DFS_5)),
        )
    }

    /** El candidato menos ocupado; en empate, el primero de la lista. */
    private fun recommend(channels: List<ChannelLoad>, candidates: List<Int>): Int? =
        candidates.mapNotNull { c -> channels.firstOrNull { it.channel == c } }.minByOrNull { it.load }?.channel
}
