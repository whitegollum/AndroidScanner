// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

/** Perfiles de velocidad (SPEC-001 FR-PORT-04, §9.3). */
enum class TimingProfile(
    /** Conexiones/sondas simultáneas en todo el escaneo. */
    val globalConcurrency: Int,
    /** Conexiones simultáneas contra un mismo host. */
    val perHostConcurrency: Int,
    val connectTimeoutMs: Int,
    val retries: Int,
    /** Tope de paquetes por segundo para barridos (ICMP, UDP). */
    val packetsPerSecond: Int,
    /** Tiempo de escucha de respuestas multicast (mDNS, SSDP). */
    val passiveWindowMs: Long,
) {
    STEALTH(16, 2, 1500, 1, 50, 5_000),
    NORMAL(128, 16, 800, 1, 500, 4_000),
    AGGRESSIVE(384, 64, 400, 0, 2000, 3_000),
    ;

    /** Espera de respuestas ICMP/UDP unicast tras el último envío. */
    val replyTimeoutMs: Int get() = maxOf(1_000, connectTimeoutMs)
}
