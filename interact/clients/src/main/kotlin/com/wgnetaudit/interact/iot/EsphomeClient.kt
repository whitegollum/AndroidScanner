// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.iot

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream

data class EsphomeInfo(
    /** La API exige cifrado Noise: no se puede leer nada sin la clave (resultado positivo). */
    val encrypted: Boolean,
    val apiVersion: String? = null,
    val serverInfo: String? = null,
    val name: String? = null,
    val friendlyName: String? = null,
    val mac: String? = null,
    val esphomeVersion: String? = null,
    val compilationTime: String? = null,
    val model: String? = null,
    val manufacturer: String? = null,
    val projectName: String? = null,
    val projectVersion: String? = null,
    val suggestedArea: String? = null,
    val webserverPort: Int? = null,
    /** La API antigua con contraseña está activada. */
    val usesPassword: Boolean? = null,
)

/**
 * API nativa de ESPHome (FR-INT-14): `HelloRequest` y `DeviceInfoRequest`, que el dispositivo responde sin
 * contraseña. Nunca envía `ConnectRequest` ni órdenes.
 */
class EsphomeClient(
    private val host: Ipv4Address,
    private val port: Int = 6053,
    private val timeoutMs: Int = 5000,
    private val sockets: SocketFactory = DefaultSocketFactory,
) {
    init {
        Targets.requireAuditable(host)
    }

    fun info(): EsphomeInfo = sockets.connect(host, port, timeoutMs).use { socket ->
        val out = socket.getOutputStream()
        val input = BufferedInputStream(socket.getInputStream())
        out.write(frame(HELLO_REQUEST, Proto().string(1, "WGnetAudit").varint(2, API_MAJOR).varint(3, API_MINOR).bytes()))
        out.flush()
        input.mark(1)
        val indicator = input.read()
        if (indicator < 0) throw ProtocolException("El dispositivo cerró la conexión")
        // 0x01 es el indicador de una trama cifrada con Noise: el dispositivo no habla en claro.
        if (indicator == NOISE_INDICATOR) return EsphomeInfo(encrypted = true)
        input.reset()
        val hello = readUntil(input, HELLO_RESPONSE)
        out.write(frame(DEVICE_INFO_REQUEST, ByteArray(0)))
        out.flush()
        val info = readUntil(input, DEVICE_INFO_RESPONSE)
        try {
            out.write(frame(DISCONNECT_REQUEST, ByteArray(0)))
            out.flush()
        } catch (_: IOException) {
        }
        EsphomeInfo(
            encrypted = false,
            apiVersion = "${hello.int(1) ?: 0}.${hello.int(2) ?: 0}",
            serverInfo = hello.string(3),
            name = info.string(2) ?: hello.string(4),
            mac = info.string(3),
            esphomeVersion = info.string(4),
            compilationTime = info.string(5),
            model = info.string(6),
            projectName = info.string(8)?.ifEmpty { null },
            projectVersion = info.string(9)?.ifEmpty { null },
            webserverPort = info.int(10)?.toInt()?.takeIf { it > 0 },
            manufacturer = info.string(12)?.ifEmpty { null },
            friendlyName = info.string(13)?.ifEmpty { null },
            suggestedArea = info.string(16)?.ifEmpty { null },
            usesPassword = info.int(1)?.let { it != 0L },
        )
    }

    private fun readUntil(input: InputStream, type: Int): Fields {
        repeat(MAX_FRAMES) {
            val (t, payload) = readFrame(input)
            if (t == type) return Fields.parse(payload)
        }
        throw ProtocolException("ESPHome no envió la respuesta $type")
    }

    companion object {
        const val HELLO_REQUEST = 1
        const val HELLO_RESPONSE = 2
        const val DISCONNECT_REQUEST = 5
        const val DEVICE_INFO_REQUEST = 9
        const val DEVICE_INFO_RESPONSE = 10
        private const val NOISE_INDICATOR = 0x01
        private const val API_MAJOR = 1L
        private const val API_MINOR = 10L
        private const val MAX_FRAMES = 20
        private const val MAX_PAYLOAD = 65_536

        fun frame(type: Int, payload: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(0)
            writeVarint(out, payload.size.toLong())
            writeVarint(out, type.toLong())
            out.write(payload)
            return out.toByteArray()
        }

        internal fun readFrame(input: InputStream): Pair<Int, ByteArray> {
            val preamble = input.read()
            if (preamble < 0) throw ProtocolException("El dispositivo cerró la conexión")
            if (preamble != 0) throw ProtocolException("Trama ESPHome no válida")
            val length = readVarint(input)
            val type = readVarint(input)
            if (length < 0 || length > MAX_PAYLOAD) throw ProtocolException("Trama ESPHome demasiado grande")
            val payload = ByteArray(length.toInt())
            var read = 0
            while (read < payload.size) {
                val n = input.read(payload, read, payload.size - read)
                if (n < 0) throw ProtocolException("Trama ESPHome truncada")
                read += n
            }
            return type.toInt() to payload
        }

        internal fun writeVarint(out: ByteArrayOutputStream, value: Long) {
            var v = value
            while (v and 0x7FL.inv() != 0L) {
                out.write(((v and 0x7F) or 0x80).toInt())
                v = v ushr 7
            }
            out.write(v.toInt())
        }

        internal fun readVarint(input: InputStream): Long {
            var result = 0L
            var shift = 0
            while (shift < MAX_VARINT_BITS) {
                val b = input.read()
                if (b < 0) throw ProtocolException("Varint truncado")
                result = result or ((b and 0x7F).toLong() shl shift)
                if (b and 0x80 == 0) return result
                shift += 7
            }
            throw ProtocolException("Varint demasiado largo")
        }

        private const val MAX_VARINT_BITS = 64
    }

    /** Escritor protobuf mínimo. */
    private class Proto {
        private val out = ByteArrayOutputStream()

        fun varint(field: Int, value: Long) = apply {
            writeVarint(out, (field shl 3).toLong())
            writeVarint(out, value)
        }

        fun string(field: Int, value: String) = apply {
            val b = value.toByteArray(Charsets.UTF_8)
            writeVarint(out, ((field shl 3) or 2).toLong())
            writeVarint(out, b.size.toLong())
            out.write(b)
        }

        fun bytes(): ByteArray = out.toByteArray()
    }
}

/** Campos de un mensaje protobuf: enteros (varint) y cadenas (longitud delimitada). */
internal class Fields private constructor(private val ints: Map<Int, Long>, private val strings: Map<Int, String>) {
    fun int(field: Int): Long? = ints[field]

    fun string(field: Int): String? = strings[field]

    companion object {
        private const val MAX_FIELDS = 200

        fun parse(payload: ByteArray): Fields {
            val ints = HashMap<Int, Long>()
            val strings = HashMap<Int, String>()
            val input = payload.inputStream()
            var count = 0
            while (input.available() > 0) {
                if (++count > MAX_FIELDS) throw ProtocolException("Demasiados campos")
                val key = EsphomeClient.readVarint(input)
                val field = (key ushr 3).toInt()
                when ((key and 0x07).toInt()) {
                    0 -> ints.putIfAbsent(field, EsphomeClient.readVarint(input))
                    1 -> skip(input, 8)
                    2 -> {
                        val len = EsphomeClient.readVarint(input)
                        if (len < 0 || len > input.available()) throw ProtocolException("Campo truncado")
                        val bytes = ByteArray(len.toInt())
                        input.read(bytes)
                        strings.putIfAbsent(field, bytes.toString(Charsets.UTF_8))
                    }
                    5 -> skip(input, 4)
                    else -> throw ProtocolException("Tipo de campo protobuf no válido")
                }
            }
            return Fields(ints, strings)
        }

        private fun skip(input: InputStream, n: Long) {
            if (input.skip(n) != n) throw ProtocolException("Campo truncado")
        }
    }
}
