// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.interact.mqtt.MqttClient
import com.wgnetaudit.interact.mqtt.MqttMessage
import com.wgnetaudit.interact.rtsp.Credentials
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import javax.inject.Inject

/** Último valor recibido en un tema. */
data class MqttTopic(
    val topic: String,
    /** Valor como texto, o en hexadecimal si no lo es; recortado a [MqttViewModel.MAX_PREVIEW] bytes. */
    val value: String,
    val binary: Boolean,
    val size: Int,
    val count: Int,
    val retained: Boolean,
)

data class MqttUiState(
    val busy: Boolean = false,
    val listening: Boolean = false,
    /** El broker aceptó la conexión sin usuario (FR-INT-08). */
    val anonymous: Boolean? = null,
    /** Filtros que el broker rechazó. */
    val rejected: List<String> = emptyList(),
    val topics: List<MqttTopic> = emptyList(),
    val messages: Int = 0,
    /** Se alcanzó el máximo de temas: los nuevos se ignoran. */
    val topicsFull: Boolean = false,
    val error: Throwable? = null,
)

/** Escucha MQTT (FR-INT-08). Las credenciales solo viven durante la conexión. */
@HiltViewModel
class MqttViewModel @Inject constructor(savedStateHandle: SavedStateHandle) : ViewModel() {
    val target: Target = savedStateHandle.target<MqttRoute>({ it.ip }, { it.port })

    private val _state = MutableStateFlow(MqttUiState())
    val state: StateFlow<MqttUiState> = _state
    private var job: Job? = null

    @Volatile
    private var client: MqttClient? = null

    fun listen(user: String, password: String, filter: String, includeSys: Boolean) {
        stop()
        job = viewModelScope.launch(Dispatchers.IO) {
            _state.value = MqttUiState(busy = true)
            val topics = LinkedHashMap<String, MqttTopic>()
            var messages = 0
            var full = false
            var lastPublish = 0L
            fun publish() {
                _state.update { it.copy(topics = topics.values.sortedBy(MqttTopic::topic), messages = messages, topicsFull = full) }
                lastPublish = System.currentTimeMillis()
            }
            try {
                val credentials = user.trim().takeIf { it.isNotEmpty() }?.let { Credentials(it, password) }
                val c = MqttClient(target.host, target.port)
                client = c
                c.connect(credentials)
                val filters = listOf(filter.trim().ifEmpty { "#" }) + (if (includeSys) listOf("\$SYS/#") else emptyList())
                val granted = c.subscribe(filters.distinct())
                val rejected = filters.distinct().filterIndexed { i, _ -> granted.getOrNull(i) == REJECTED }
                _state.update { it.copy(busy = false, listening = true, anonymous = credentials == null, rejected = rejected) }
                val context = currentCoroutineContext()
                c.listen(keepListening = { context.isActive }) { message ->
                    messages++
                    val previous = topics[message.topic]
                    if (previous != null || topics.size < MAX_TOPICS) {
                        topics[message.topic] = topic(message, (previous?.count ?: 0) + 1)
                    } else {
                        full = true
                    }
                    if (System.currentTimeMillis() - lastPublish >= PUBLISH_INTERVAL_MS) publish()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                // Cerrar el cliente para detener la escucha también acaba aquí: no es un error.
                if (client != null) _state.update { it.copy(error = e) }
            } catch (e: IllegalArgumentException) {
                _state.update { it.copy(error = e) }
            } finally {
                publish()
                client?.close()
                client = null
                _state.update { it.copy(busy = false, listening = false) }
            }
        }
    }

    fun stop() {
        val c = client
        client = null
        c?.close()
        job?.cancel()
        job = null
    }

    override fun onCleared() {
        stop()
    }

    companion object {
        const val MAX_TOPICS = 500
        const val MAX_PREVIEW = 4096
        private const val REJECTED = 0x80
        private const val PUBLISH_INTERVAL_MS = 300L

        internal fun topic(m: MqttMessage, count: Int): MqttTopic {
            val bytes = m.payload.copyOf(minOf(m.payload.size, MAX_PREVIEW))
            val text = textOrNull(bytes)
            return MqttTopic(
                topic = m.topic,
                value = text ?: bytes.joinToString(" ") { "%02x".format(it) },
                binary = text == null,
                size = m.payload.size,
                count = count,
                retained = m.retained,
            )
        }

        /** Texto UTF-8 sin caracteres de control (salvo saltos y tabuladores); nulo si es binario. */
        internal fun textOrNull(bytes: ByteArray): String? {
            // Si se recortó, el corte puede haber partido un carácter multibyte (hasta 3 bytes sobrantes).
            val trims = if (bytes.size >= MAX_PREVIEW) MAX_UTF8_TAIL else 0
            for (trim in 0..trims) {
                val text = try {
                    Charsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes, 0, bytes.size - trim)).toString()
                } catch (_: CharacterCodingException) {
                    continue
                }
                return text.takeIf { t -> t.none { it.isISOControl() && it != '\n' && it != '\r' && it != '\t' } }
            }
            return null
        }

        private const val MAX_UTF8_TAIL = 3
    }
}
