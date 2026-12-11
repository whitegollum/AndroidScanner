// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.mqtt

import com.wgnetaudit.interact.ProtocolException
import java.io.ByteArrayOutputStream
import java.io.InputStream

/** Paquete MQTT recibido: tipo, flags y contenido tras la cabecera fija. */
class MqttPacket(val type: Int, val flags: Int, val body: ByteArray)

/** Mensaje publicado en un tema. */
data class MqttMessage(val topic: String, val payload: ByteArray, val qos: Int, val retained: Boolean) {
    override fun equals(other: Any?) = other is MqttMessage && topic == other.topic && payload.contentEquals(other.payload) &&
        qos == other.qos && retained == other.retained

    override fun hashCode() = topic.hashCode() * 31 + payload.contentHashCode()
}

/** Codificación MQTT 3.1.1 de los paquetes que usa el cliente de escucha (FR-INT-08). */
object MqttCodec {
    const val CONNECT = 1
    const val CONNACK = 2
    const val PUBLISH = 3
    const val PUBACK = 4
    const val PUBREC = 5
    const val PUBREL = 6
    const val PUBCOMP = 7
    const val SUBSCRIBE = 8
    const val SUBACK = 9
    const val PINGREQ = 12
    const val PINGRESP = 13
    const val DISCONNECT = 14

    const val MAX_PACKET = 262_144
    private const val PROTOCOL_LEVEL_311 = 4
    private const val FLAG_CLEAN_SESSION = 0x02
    private const val FLAG_PASSWORD = 0x40
    private const val FLAG_USER = 0x80
    private const val SUBSCRIBE_FLAGS = 0x02
    private const val PUBREL_FLAGS = 0x02
    private const val MAX_STRING = 65_535

    fun connect(clientId: String, user: String?, password: String?, keepAliveSeconds: Int): ByteArray {
        val body = ByteArrayOutputStream()
        body.writeString("MQTT")
        body.write(PROTOCOL_LEVEL_311)
        var flags = FLAG_CLEAN_SESSION
        if (user != null) flags = flags or FLAG_USER
        if (user != null && password != null) flags = flags or FLAG_PASSWORD
        body.write(flags)
        body.write(keepAliveSeconds shr 8 and 0xFF)
        body.write(keepAliveSeconds and 0xFF)
        body.writeString(clientId)
        if (user != null) body.writeString(user)
        if (user != null && password != null) body.writeString(password)
        return packet(CONNECT, 0, body.toByteArray())
    }

    /** SUBSCRIBE con QoS 0 para todos los filtros. */
    fun subscribe(packetId: Int, filters: List<String>): ByteArray {
        require(filters.isNotEmpty()) { "Hace falta al menos un filtro" }
        val body = ByteArrayOutputStream()
        body.writeShort(packetId)
        filters.forEach {
            body.writeString(it)
            body.write(0)
        }
        return packet(SUBSCRIBE, SUBSCRIBE_FLAGS, body.toByteArray())
    }

    fun ack(type: Int, packetId: Int): ByteArray {
        require(type == PUBACK || type == PUBREC || type == PUBREL || type == PUBCOMP)
        return packet(type, if (type == PUBREL) PUBREL_FLAGS else 0, byteArrayOf((packetId shr 8).toByte(), packetId.toByte()))
    }

    fun pingReq(): ByteArray = packet(PINGREQ, 0, ByteArray(0))

    fun disconnect(): ByteArray = packet(DISCONNECT, 0, ByteArray(0))

    internal fun packet(type: Int, flags: Int, body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(type shl 4 or flags)
        var length = body.size
        do {
            var digit = length % 128
            length /= 128
            if (length > 0) digit = digit or 0x80
            out.write(digit)
        } while (length > 0)
        out.write(body)
        return out.toByteArray()
    }

    /** Lee un paquete completo; nulo si la conexión se cerró limpiamente antes de empezarlo. */
    fun read(input: InputStream, maxPacket: Int = MAX_PACKET): MqttPacket? {
        val first = input.read()
        if (first < 0) return null
        return readRest(first, input, maxPacket)
    }

    /** Lee el resto de un paquete cuyo primer byte ya se ha leído. */
    fun readRest(first: Int, input: InputStream, maxPacket: Int = MAX_PACKET): MqttPacket {
        var multiplier = 1
        var length = 0
        var bytes = 0
        while (true) {
            val b = input.read()
            if (b < 0) throw ProtocolException("Paquete MQTT truncado")
            length += (b and 0x7F) * multiplier
            if (b and 0x80 == 0) break
            multiplier *= 128
            if (++bytes >= 4) throw ProtocolException("Longitud MQTT no válida")
        }
        if (length > maxPacket) throw ProtocolException("Mensaje MQTT demasiado grande (${length / 1024} KB)")
        val body = ByteArray(length)
        var read = 0
        while (read < length) {
            val n = input.read(body, read, length - read)
            if (n < 0) throw ProtocolException("Paquete MQTT truncado")
            read += n
        }
        return MqttPacket(first ushr 4, first and 0x0F, body)
    }

    /** CONNACK → (sesión presente, código de retorno). */
    fun parseConnack(p: MqttPacket): Pair<Boolean, Int> {
        if (p.type != CONNACK || p.body.size < 2) throw ProtocolException("Se esperaba CONNACK")
        return (p.body[0].toInt() and 1 == 1) to (p.body[1].toInt() and 0xFF)
    }

    /** SUBACK → códigos concedidos (0x80 = rechazado). */
    fun parseSuback(p: MqttPacket): Pair<Int, List<Int>> {
        if (p.type != SUBACK || p.body.size < 3) throw ProtocolException("Se esperaba SUBACK")
        return u16(p.body, 0) to p.body.drop(2).map { it.toInt() and 0xFF }
    }

    /** PUBLISH → (mensaje, identificador de paquete si QoS > 0). */
    fun parsePublish(p: MqttPacket): Pair<MqttMessage, Int?> {
        if (p.type != PUBLISH || p.body.size < 2) throw ProtocolException("PUBLISH no válido")
        val qos = p.flags shr 1 and 0x03
        if (qos == 3) throw ProtocolException("QoS no válido")
        val topicLength = u16(p.body, 0)
        var offset = 2 + topicLength
        if (offset > p.body.size) throw ProtocolException("Tema truncado")
        val topic = String(p.body, 2, topicLength, Charsets.UTF_8)
        var packetId: Int? = null
        if (qos > 0) {
            if (offset + 2 > p.body.size) throw ProtocolException("PUBLISH sin identificador")
            packetId = u16(p.body, offset)
            offset += 2
        }
        return MqttMessage(topic, p.body.copyOfRange(offset, p.body.size), qos, p.flags and 1 == 1) to packetId
    }

    fun packetId(p: MqttPacket): Int {
        if (p.body.size < 2) throw ProtocolException("Paquete sin identificador")
        return u16(p.body, 0)
    }

    private fun u16(b: ByteArray, i: Int) = (b[i].toInt() and 0xFF shl 8) or (b[i + 1].toInt() and 0xFF)

    private fun ByteArrayOutputStream.writeShort(v: Int) {
        write(v shr 8 and 0xFF)
        write(v and 0xFF)
    }

    private fun ByteArrayOutputStream.writeString(s: String) {
        val bytes = s.toByteArray(Charsets.UTF_8)
        require(bytes.size <= MAX_STRING) { "Texto demasiado largo" }
        writeShort(bytes.size)
        write(bytes)
    }
}
