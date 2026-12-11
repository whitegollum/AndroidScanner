// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.mqtt

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.DefaultSocketFactory
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.SocketFactory
import com.wgnetaudit.interact.Targets
import com.wgnetaudit.interact.rtsp.Credentials
import java.io.BufferedInputStream
import java.io.IOException
import java.net.Socket
import java.net.SocketTimeoutException
import kotlin.random.Random

/** El broker rechazó la conexión con un código de CONNACK (1–5). */
class MqttRefusedException(val code: Int) : IOException("El broker rechazó la conexión (código $code)") {
    val notAuthorized: Boolean get() = code == BAD_CREDENTIALS || code == NOT_AUTHORIZED

    companion object {
        const val BAD_CREDENTIALS = 4
        const val NOT_AUTHORIZED = 5
    }
}

/**
 * Cliente MQTT 3.1.1 de solo escucha (FR-INT-08): se conecta, se suscribe con QoS 0 y entrega lo que
 * publica el broker. Nunca publica; solo envía los acuses que exige el protocolo.
 */
class MqttClient(
    private val host: Ipv4Address,
    private val port: Int = 1883,
    private val timeoutMs: Int = 8000,
    private val sockets: SocketFactory = DefaultSocketFactory,
    private val keepAliveSeconds: Int = 30,
) : AutoCloseable {
    private var socket: Socket? = null
    private var input: BufferedInputStream? = null
    private val writeLock = Any()
    private var lastSent = 0L
    private var nextPacketId = 1
    private val pending = ArrayDeque<MqttPacket>()

    @Volatile
    private var closed = false

    init {
        Targets.requireAuditable(host)
    }

    /** Conecta y devuelve si el broker conservaba una sesión. Lanza [MqttRefusedException] si la rechaza. */
    fun connect(credentials: Credentials?, clientId: String = "wgnetaudit-" + Random.nextInt(0x10000, 0xFFFFF).toString(16)): Boolean {
        credentials?.let {
            Targets.requireSingleLine(it.user, "El usuario")
        }
        val s = sockets.connect(host, port, timeoutMs)
        socket = s
        input = BufferedInputStream(s.getInputStream())
        send(MqttCodec.connect(clientId, credentials?.user, credentials?.password, keepAliveSeconds))
        val packet = MqttCodec.read(input!!) ?: throw ProtocolException("El broker cerró la conexión")
        val (sessionPresent, code) = MqttCodec.parseConnack(packet)
        if (code != 0) {
            close()
            throw MqttRefusedException(code)
        }
        return sessionPresent
    }

    /** Se suscribe con QoS 0 y devuelve el código concedido para cada filtro (0x80 = rechazado). */
    fun subscribe(filters: List<String>): List<Int> {
        filters.forEach {
            Targets.requireSingleLine(it, "El tema")
            require(it.isNotEmpty()) { "El tema no puede estar vacío" }
        }
        val id = nextPacketId++
        send(MqttCodec.subscribe(id, filters))
        while (true) {
            val packet = MqttCodec.read(requireNotNull(input)) ?: throw ProtocolException("El broker cerró la conexión")
            if (packet.type == MqttCodec.SUBACK) {
                val (ackId, codes) = MqttCodec.parseSuback(packet)
                if (ackId == id) return codes
            } else if (pending.size < MAX_PENDING) {
                // Mensajes retenidos que llegan antes del SUBACK: se entregan al empezar la escucha.
                pending += packet
            }
        }
    }

    /**
     * Escucha hasta que [keepListening] devuelva false, se cierre el cliente o pase [maxDurationMs].
     * Mantiene la conexión viva con PINGREQ.
     */
    fun listen(maxDurationMs: Long = MAX_LISTEN_MS, keepListening: () -> Boolean = { true }, onMessage: (MqttMessage) -> Unit) {
        val s = requireNotNull(socket)
        val stream = requireNotNull(input)
        val keepAliveMs = keepAliveSeconds * 1000L
        val end = System.currentTimeMillis() + maxDurationMs
        var lastReceived = System.currentTimeMillis()
        while (!closed && keepListening() && System.currentTimeMillis() < end) {
            val now = System.currentTimeMillis()
            if (now - lastSent >= keepAliveMs / 2) send(MqttCodec.pingReq())
            if (now - lastReceived > keepAliveMs * 3 / 2) throw SocketTimeoutException("El broker dejó de responder")
            val packet = pending.removeFirstOrNull() ?: run {
                // Se espera el primer byte poco a poco para poder parar; el resto del paquete, con el tiempo normal.
                s.soTimeout = POLL_MS
                val first = try {
                    stream.read()
                } catch (_: SocketTimeoutException) {
                    null
                }
                if (first != null && first < 0) throw ProtocolException("El broker cerró la conexión")
                first?.let {
                    s.soTimeout = timeoutMs
                    MqttCodec.readRest(it, stream)
                }
            } ?: continue
            lastReceived = System.currentTimeMillis()
            when (packet.type) {
                MqttCodec.PUBLISH -> {
                    val (message, id) = MqttCodec.parsePublish(packet)
                    when (message.qos) {
                        1 -> send(MqttCodec.ack(MqttCodec.PUBACK, id!!))
                        2 -> send(MqttCodec.ack(MqttCodec.PUBREC, id!!))
                    }
                    onMessage(message)
                }
                MqttCodec.PUBREL -> send(MqttCodec.ack(MqttCodec.PUBCOMP, MqttCodec.packetId(packet)))
                else -> Unit // PINGRESP, SUBACK tardíos…
            }
        }
    }

    private fun send(bytes: ByteArray) = synchronized(writeLock) {
        val out = requireNotNull(socket).getOutputStream()
        out.write(bytes)
        out.flush()
        lastSent = System.currentTimeMillis()
    }

    /** Envía DISCONNECT si es posible y cierra; se puede llamar desde otro hilo para cortar la escucha. */
    override fun close() {
        if (closed) return
        closed = true
        socket?.let { s ->
            try {
                synchronized(writeLock) {
                    s.getOutputStream().write(MqttCodec.disconnect())
                    s.getOutputStream().flush()
                }
            } catch (_: IOException) {
            }
            try {
                s.close()
            } catch (_: IOException) {
            }
        }
    }

    companion object {
        const val MAX_LISTEN_MS = 10 * 60 * 1000L
        private const val POLL_MS = 1000
        private const val MAX_PENDING = 1000
    }
}
