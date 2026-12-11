// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.ServiceFingerprint

/** Decodificadores de protocolos binarios que no se pueden expresar bien con expresiones regulares. */
internal object BinaryDecoders {

    fun decode(name: String, banner: ByteArray, response: ByteArray): ServiceFingerprint? = when (name) {
        "smb2" -> smb2(response)
        "rfb-security" -> rfbSecurity(response)
        else -> null
    }

    /** Respuesta SMB2 NEGOTIATE: dialecto elegido por el servidor (MS-SMB2 §2.2.4). */
    fun smb2(r: ByteArray): ServiceFingerprint? {
        // NBSS (4) + cabecera SMB2 (64) + StructureSize (2) + SecurityMode (2) + DialectRevision (2)
        if (r.size < 4 + 64 + 6) return null
        if (r[4] != 0xFE.toByte() || r[5] != 'S'.code.toByte() || r[6] != 'M'.code.toByte() || r[7] != 'B'.code.toByte()) return null
        val status = u32le(r, 4 + 8)
        if (status != 0L) return null
        val dialect = u16le(r, 4 + 64 + 4)
        val label = DIALECTS[dialect] ?: "0x%04x".format(dialect)
        val signingRequired = (u16le(r, 4 + 64 + 2) and 0x02) != 0
        return ServiceFingerprint(
            service = "smb",
            product = "SMB",
            version = label,
            extraInfo = if (signingRequired) "firma obligatoria" else "firma no obligatoria",
            confidence = Confidence.MEDIUM,
        )
    }

    /**
     * Tipos de seguridad VNC (RFC 6143 §7.1.2) tras enviar la versión del cliente. Solo se leen:
     * nunca se elige uno ni se intenta autenticar (FR-FP-05).
     */
    fun rfbSecurity(r: ByteArray): ServiceFingerprint? {
        if (r.isEmpty()) return null
        val count = r[0].toInt() and 0xFF
        if (count == 0 || r.size < 1 + count) return null
        val types = (1..count).map { r[it].toInt() and 0xFF }
        val names = types.joinToString(", ") { RFB_TYPES[it]?.let { n -> "$it ($n)" } ?: it.toString() }
        return ServiceFingerprint(
            service = "vnc",
            product = "VNC",
            extraInfo = "seguridad: $names",
            confidence = Confidence.MEDIUM,
        )
    }

    private fun u16le(b: ByteArray, i: Int) = (b[i].toInt() and 0xFF) or ((b[i + 1].toInt() and 0xFF) shl 8)

    private fun u32le(b: ByteArray, i: Int): Long =
        (u16le(b, i).toLong()) or (u16le(b, i + 2).toLong() shl 16)

    private val DIALECTS = mapOf(0x0202 to "2.0.2", 0x0210 to "2.1", 0x0300 to "3.0", 0x0302 to "3.0.2", 0x0311 to "3.1.1")

    /** 1 = sin autenticación: lo marcará el motor de reglas (SVC-VNC-NOAUTH, M5). */
    private val RFB_TYPES = mapOf(1 to "None", 2 to "VNC Authentication", 5 to "RA2", 6 to "RA2ne", 16 to "Tight",
        18 to "TLS", 19 to "VeNCrypt", 30 to "Apple ARD")
}
