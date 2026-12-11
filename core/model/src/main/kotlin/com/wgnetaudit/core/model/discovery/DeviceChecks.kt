// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.discovery

import kotlinx.serialization.Serializable

/** Redirección de puertos que el router abrió por UPnP. */
@Serializable
data class UpnpMappingObservation(
    val protocol: String,
    val externalPort: Int,
    val internalClient: String,
    val internalPort: Int,
    val description: String? = null,
    val permanent: Boolean = false,
    /** Expone un servicio delicado (administración remota, ficheros, cámaras, bases de datos…). */
    val sensitive: Boolean = false,
    val enabled: Boolean = true,
)

/** Recurso NFS exportado y los clientes a los que se ofrece (FR-INT-20). */
@Serializable
data class NfsExportObservation(val path: String, val clients: List<String> = emptyList()) {
    /** Cualquier equipo puede montarlo: sin lista de clientes, `*`, `everyone` o `0.0.0.0/0`. */
    val world: Boolean
        get() = clients.isEmpty() || clients.any { it.trim() in WORLD }

    private companion object {
        val WORLD = setOf("*", "everyone", "(everyone)", "0.0.0.0/0", "0.0.0.0/0.0.0.0", "*.*")
    }
}

/**
 * Resultado de las comprobaciones automáticas de configuración de un dispositivo (SPEC-001 FR-INT-16).
 * Cada campo es nulo si la comprobación no se hizo o no obtuvo respuesta.
 */
@Serializable
data class DeviceChecks(
    val upnpMappings: List<UpnpMappingObservation>? = null,
    val shellyAuthDisabled: Boolean? = null,
    val shellyModel: String? = null,
    val esphomeEncrypted: Boolean? = null,
    val esphomeVersion: String? = null,
    val onvifOpenInfo: Boolean? = null,
    val onvifModel: String? = null,
    val netbiosUsers: List<String>? = null,
    val castName: String? = null,
    val castSsid: String? = null,
    /** Impresora IPP (FR-INT-18). */
    val ippModel: String? = null,
    val ippFirmware: String? = null,
    val ippName: String? = null,
    /** Ofrece alguna URI cifrada (`ipps` o seguridad `tls`). */
    val ippSecure: Boolean? = null,
    /** DNS del router (FR-INT-19). */
    val dnsVersion: String? = null,
    /** CPE del servidor DNS (dnsmasq, Unbound, BIND…) para buscar sus vulnerabilidades. */
    val dnsCpe: String? = null,
    val dnsDnssecValidates: Boolean? = null,
    val dnsRebindProtected: Boolean? = null,
    /** rpcbind y NFS (FR-INT-20): programas RPC (`nfs v3/tcp 2049`) y recursos exportados. */
    val rpcPrograms: List<String>? = null,
    val nfsExports: List<NfsExportObservation>? = null,
) {
    val isEmpty: Boolean get() = this == DeviceChecks()

    /** Combina dos resultados; los campos de [other] ganan si no son nulos. */
    fun merge(other: DeviceChecks) = DeviceChecks(
        upnpMappings = other.upnpMappings ?: upnpMappings,
        shellyAuthDisabled = other.shellyAuthDisabled ?: shellyAuthDisabled,
        shellyModel = other.shellyModel ?: shellyModel,
        esphomeEncrypted = other.esphomeEncrypted ?: esphomeEncrypted,
        esphomeVersion = other.esphomeVersion ?: esphomeVersion,
        onvifOpenInfo = other.onvifOpenInfo ?: onvifOpenInfo,
        onvifModel = other.onvifModel ?: onvifModel,
        netbiosUsers = other.netbiosUsers ?: netbiosUsers,
        castName = other.castName ?: castName,
        castSsid = other.castSsid ?: castSsid,
        ippModel = other.ippModel ?: ippModel,
        ippFirmware = other.ippFirmware ?: ippFirmware,
        ippName = other.ippName ?: ippName,
        ippSecure = other.ippSecure ?: ippSecure,
        dnsVersion = other.dnsVersion ?: dnsVersion,
        dnsCpe = other.dnsCpe ?: dnsCpe,
        dnsDnssecValidates = other.dnsDnssecValidates ?: dnsDnssecValidates,
        dnsRebindProtected = other.dnsRebindProtected ?: dnsRebindProtected,
        rpcPrograms = other.rpcPrograms ?: rpcPrograms,
        nfsExports = other.nfsExports ?: nfsExports,
    )
}
