// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.ports

import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.math.abs

/**
 * Limitador de ritmo con control de congestión AIMD (SPEC-001 §9.3): reparte los intentos a
 * [basePerSecond] como máximo; ante errores locales (EMFILE, ENOBUFS…) reduce el ritmo a la mitad
 * y lo recupera poco a poco con los éxitos.
 */
class RateLimiter(
    private val basePerSecond: Int,
    private val clock: () -> Long = System::nanoTime,
    private val sleep: suspend (Long) -> Unit = { delay(it) },
) {
    private val mutex = Mutex()
    private var nextSlot = 0L
    private var currentPerSecond = basePerSecond.toDouble()
    private val minPerSecond = (basePerSecond / MAX_SLOWDOWN).coerceAtLeast(1.0)

    val rate: Double get() = currentPerSecond

    suspend fun acquire() {
        val waitNanos = mutex.withLock {
            val now = clock()
            val slot = maxOf(now, nextSlot)
            nextSlot = slot + (NANOS_PER_SECOND / currentPerSecond).toLong()
            slot - now
        }
        if (waitNanos >= NANOS_PER_MILLI) sleep(waitNanos / NANOS_PER_MILLI)
    }

    suspend fun onLocalError() = mutex.withLock {
        currentPerSecond = (currentPerSecond / 2).coerceAtLeast(minPerSecond)
    }

    suspend fun onSuccess() = mutex.withLock {
        currentPerSecond = (currentPerSecond + ADDITIVE_STEP).coerceAtMost(basePerSecond.toDouble())
    }

    private companion object {
        const val NANOS_PER_SECOND = 1_000_000_000.0
        const val NANOS_PER_MILLI = 1_000_000L
        const val MAX_SLOWDOWN = 16.0
        const val ADDITIVE_STEP = 2.0
    }
}

/**
 * Estimador de RTT por host para el tiempo de espera adaptativo (FR-PORT-04, estilo RFC 6298):
 * `timeout = clamp(srtt + 4·rttvar, mínimo, máximo del perfil)`.
 */
class RttEstimator(private val minTimeoutMs: Int, private val maxTimeoutMs: Int, seedMs: Double? = null) {
    private var srtt: Double? = null
    private var rttvar = 0.0

    init {
        seedMs?.takeIf { it > 0 }?.let { sample(it) }
    }

    @Synchronized
    fun sample(rttMs: Double) {
        val current = srtt
        if (current == null) {
            srtt = rttMs
            rttvar = rttMs / 2
        } else {
            rttvar = (1 - BETA) * rttvar + BETA * abs(current - rttMs)
            srtt = (1 - ALPHA) * current + ALPHA * rttMs
        }
    }

    @Synchronized
    fun timeoutMs(): Int {
        val estimate = srtt ?: return maxTimeoutMs
        return (estimate + K * rttvar).toInt().coerceIn(minTimeoutMs, maxTimeoutMs)
    }

    private companion object {
        const val ALPHA = 0.125
        const val BETA = 0.25
        const val K = 4
    }
}
