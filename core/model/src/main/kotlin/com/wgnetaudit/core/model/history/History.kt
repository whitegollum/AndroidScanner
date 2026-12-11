// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.history

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.audit.Grade
import com.wgnetaudit.core.model.audit.WifiObservation
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.discovery.Host
import com.wgnetaudit.core.model.discovery.NameSource
import com.wgnetaudit.core.model.network.WifiDetails
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable

/**
 * Identidad estable de un dispositivo entre escaneos (SPEC-001 §7.3): la IP cambia con DHCP y la MAC
 * no está disponible (PLT-03), así que se usa el identificador más estable que haya.
 */
object HostIdentity {
    fun keyOf(host: Host): String {
        if (host.isSelf) return "self"
        if (host.isGateway) return "gateway"
        host.upnp?.udn?.takeIf { it.isNotBlank() }?.let { return "udn:${it.lowercase()}" }
        host.names.firstOrNull { it.source == NameSource.MDNS }?.let { return "mdns:${it.name.lowercase().removeSuffix(".")}" }
        host.services.firstNotNullOfOrNull { it.instance?.takeIf(String::isNotBlank) }?.let { return "svc:${it.lowercase()}" }
        host.names.firstOrNull { it.source == NameSource.NETBIOS }?.let { return "netbios:${it.name.lowercase()}" }
        host.ports.firstNotNullOfOrNull { it.fingerprint?.tls?.certificate }?.let { c ->
            return "cert:${c.subject.lowercase()}:${c.notBeforeMillis}"
        }
        host.mac?.takeIf { !isRandomized(it) }?.let { return "mac:${it.lowercase()}" }
        return "ip:${host.ip}"
    }

    /** MAC "localmente administrada" (bit 2 del primer octeto): aleatorizada por el dispositivo (PLT-04). */
    internal fun isRandomized(mac: String): Boolean =
        mac.substringBefore(':').toIntOrNull(16)?.let { it and 0x02 != 0 } ?: true

    fun identities(hosts: List<Host>): Map<Ipv4Address, String> = hosts.associate { it.ip to keyOf(it) }
}

/** Clave de una red para el historial: SSID+BSSID si se conocen, si no la subred y la puerta de enlace. */
object NetworkKeys {
    fun of(wifi: WifiDetails?, target: String, gateway: Ipv4Address?): String {
        val ssid = wifi?.ssid
        val bssid = wifi?.bssid
        return if (ssid != null && bssid != null) "wifi:$ssid|${bssid.lowercase()}" else "net:$target|${gateway ?: "-"}"
    }
}

enum class SessionStatus { RUNNING, COMPLETED, CANCELLED, FAILED, INTERRUPTED }

/** Todo lo que se guarda de un escaneo (SPEC-001 §7.1, D-30). */
@Serializable
data class ScanSnapshot(
    val schema: Int = 1,
    val networkKey: String,
    val networkName: String?,
    val target: String,
    val gateway: Ipv4Address?,
    val startedAtMillis: Long,
    val finishedAtMillis: Long?,
    val hosts: List<Host>,
    val findings: List<Finding> = emptyList(),
    val score: Int? = null,
    val grade: Grade? = null,
    val wifi: WifiObservation? = null,
    /** IP → identidad estable (§7.3) en el momento del escaneo. */
    val identities: Map<String, String> = emptyMap(),
)

/** Fila del historial, sin la instantánea completa. */
data class SessionSummary(
    val id: Long,
    val networkKey: String,
    val startedAtMillis: Long,
    val finishedAtMillis: Long?,
    val status: SessionStatus,
    val score: Int?,
    val grade: Grade?,
    val hostCount: Int,
    val counts: Map<FindingSeverity, Int>,
    val target: String,
    /** Última fase completada antes de interrumpirse (para reanudar, §9.4). */
    val checkpointPhase: String?,
)

/** Historial de escaneos (FR-REP-01) y puntos de reanudación (§9.4). */
interface ScanHistory {
    fun sessions(networkKey: String): Flow<List<SessionSummary>>

    suspend fun summary(id: Long): SessionSummary?

    suspend fun snapshot(id: Long): ScanSnapshot?

    /** Petición original (JSON del motor) para reanudar. */
    suspend fun requestJson(id: Long): String?

    suspend fun begin(networkKey: String, target: String, startedAtMillis: Long, requestJson: String): Long

    suspend fun checkpoint(id: Long, phase: String, snapshot: ScanSnapshot)

    suspend fun finish(id: Long, status: SessionStatus, snapshot: ScanSnapshot)

    /** Al arrancar: los escaneos que seguían "en curso" se interrumpieron con el proceso. */
    suspend fun markRunningAsInterrupted(): Int

    suspend fun latestInterrupted(networkKey: String): SessionSummary?

    suspend fun delete(id: Long)
}

/** Dispositivo del inventario de una red (FR-DISC-06). */
data class KnownDevice(
    val networkKey: String,
    val identity: String,
    val label: String?,
    val trusted: Boolean,
    val firstSeenMillis: Long,
    val lastSeenMillis: Long,
    val lastIp: String?,
    val lastName: String?,
    val deviceType: DeviceType,
    /** Última MAC conocida (vista en un escaneo o escrita por el usuario) para Wake-on-LAN (FR-INT-22, D-54). */
    val lastMac: String? = null,
)

data class SeenDevice(val identity: String, val ip: String, val name: String?, val deviceType: DeviceType, val mac: String? = null)

interface DeviceInventory {
    fun devices(networkKey: String): Flow<List<KnownDevice>>

    suspend fun knownIdentities(networkKey: String): Set<String>

    suspend fun recordSeen(networkKey: String, devices: List<SeenDevice>, nowMillis: Long)

    suspend fun setLabel(networkKey: String, identity: String, label: String?)

    suspend fun setTrusted(networkKey: String, identity: String, trusted: Boolean)

    suspend fun setMac(networkKey: String, identity: String, mac: String?)
}

/** Dispositivos nuevos del escaneo actual, calculados al terminar contra el inventario (FR-DISC-06). */
interface NewDeviceTracker {
    val newDevices: StateFlow<Set<Ipv4Address>>
}
