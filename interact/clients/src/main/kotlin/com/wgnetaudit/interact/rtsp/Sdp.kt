// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.rtsp

/** Pista de un SDP: tipo de medio (`video`, `audio`…), códec y parámetros. */
data class SdpTrack(
    val media: String,
    val codec: String? = null,
    val clockRate: Int? = null,
    val control: String? = null,
    val resolution: String? = null,
)

data class SdpSession(val name: String?, val info: String?, val tracks: List<SdpTrack>)

/** Parser mínimo de SDP (RFC 8866) para describir lo que ofrece una cámara. */
object Sdp {
    private const val MAX_LINES = 500
    private const val MAX_TRACKS = 16

    fun parse(text: String): SdpSession {
        var name: String? = null
        var info: String? = null
        val tracks = mutableListOf<MutableTrack>()
        for (raw in text.lineSequence().take(MAX_LINES)) {
            val line = raw.trimEnd('\r')
            if (line.length < 2 || line[1] != '=') continue
            val value = line.substring(2)
            val current = tracks.lastOrNull()
            when (line[0]) {
                's' -> if (current == null) name = value.trim().takeIf { it.isNotEmpty() && it != "-" }?.take(200)
                'i' -> if (current == null) info = value.trim().take(200)
                'm' -> if (tracks.size < MAX_TRACKS) {
                    val parts = value.split(' ')
                    tracks += MutableTrack(parts.first(), parts.drop(3).firstOrNull()?.toIntOrNull())
                }
                'a' -> current?.attribute(value)
            }
        }
        return SdpSession(name, info, tracks.map { it.build() })
    }

    private class MutableTrack(val media: String, val payload: Int?) {
        var codec: String? = staticCodec(payload)
        var clockRate: Int? = null
        var control: String? = null
        var resolution: String? = null

        fun attribute(value: String) {
            val key = value.substringBefore(':')
            val rest = value.substringAfter(':', "")
            when (key) {
                "rtpmap" -> {
                    val pt = rest.substringBefore(' ').toIntOrNull()
                    if (payload == null || pt == payload) {
                        val enc = rest.substringAfter(' ').split('/')
                        codec = enc.getOrNull(0)?.take(32)
                        clockRate = enc.getOrNull(1)?.toIntOrNull()
                    }
                }
                "control" -> control = rest.take(200)
                "framesize" -> resolution = rest.substringAfter(' ').take(20)
                "x-dimensions" -> resolution = rest.replace(',', 'x').take(20)
            }
        }

        fun build() = SdpTrack(media.take(16), codec, clockRate, control, resolution)

        private fun staticCodec(pt: Int?): String? = when (pt) {
            0 -> "PCMU"
            8 -> "PCMA"
            14 -> "MPA"
            26 -> "JPEG"
            32 -> "MPV"
            else -> null
        }
    }
}
