// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.snmp

/** Subárbol predefinido para recorrer desde la pantalla SNMP. */
data class SnmpSubtree(val id: String, val oid: String)

/** Nombres de los OIDs más habituales de MIB-2 y HOST-RESOURCES, para mostrarlos legibles. */
object SnmpMib {
    val SYSTEM_OIDS = listOf(
        "1.3.6.1.2.1.1.1.0", // sysDescr
        "1.3.6.1.2.1.1.2.0", // sysObjectID
        "1.3.6.1.2.1.1.3.0", // sysUpTime
        "1.3.6.1.2.1.1.4.0", // sysContact
        "1.3.6.1.2.1.1.5.0", // sysName
        "1.3.6.1.2.1.1.6.0", // sysLocation
    )

    val SUBTREES = listOf(
        SnmpSubtree("system", "1.3.6.1.2.1.1"),
        SnmpSubtree("interfaces", "1.3.6.1.2.1.2.2.1.2"),
        SnmpSubtree("mac", "1.3.6.1.2.1.2.2.1.6"),
        SnmpSubtree("ip", "1.3.6.1.2.1.4.20.1.1"),
        SnmpSubtree("routes", "1.3.6.1.2.1.4.21.1.7"),
        SnmpSubtree("arp", "1.3.6.1.2.1.4.22.1.2"),
        SnmpSubtree("processes", "1.3.6.1.2.1.25.4.2.1.2"),
        SnmpSubtree("software", "1.3.6.1.2.1.25.6.3.1.2"),
        SnmpSubtree("storage", "1.3.6.1.2.1.25.2.3.1.3"),
        SnmpSubtree("mib2", "1.3.6.1.2.1"),
    )

    private val NAMES = mapOf(
        "1.3.6.1.2.1.1.1" to "sysDescr",
        "1.3.6.1.2.1.1.2" to "sysObjectID",
        "1.3.6.1.2.1.1.3" to "sysUpTime",
        "1.3.6.1.2.1.1.4" to "sysContact",
        "1.3.6.1.2.1.1.5" to "sysName",
        "1.3.6.1.2.1.1.6" to "sysLocation",
        "1.3.6.1.2.1.1.7" to "sysServices",
        "1.3.6.1.2.1.2.2.1.2" to "ifDescr",
        "1.3.6.1.2.1.2.2.1.3" to "ifType",
        "1.3.6.1.2.1.2.2.1.5" to "ifSpeed",
        "1.3.6.1.2.1.2.2.1.6" to "ifPhysAddress",
        "1.3.6.1.2.1.2.2.1.8" to "ifOperStatus",
        "1.3.6.1.2.1.4.20.1.1" to "ipAdEntAddr",
        "1.3.6.1.2.1.4.21.1.7" to "ipRouteNextHop",
        "1.3.6.1.2.1.4.22.1.2" to "ipNetToMediaPhysAddress",
        "1.3.6.1.2.1.25.2.3.1.3" to "hrStorageDescr",
        "1.3.6.1.2.1.25.4.2.1.2" to "hrSWRunName",
        "1.3.6.1.2.1.25.6.3.1.2" to "hrSWInstalledName",
    )

    /** `1.3.6.1.2.1.1.5.0` → `sysName.0`; si no se conoce, el OID tal cual. */
    fun name(oid: String): String {
        var prefix = oid
        while (true) {
            NAMES[prefix]?.let { return it + oid.removePrefix(prefix) }
            val dot = prefix.lastIndexOf('.')
            if (dot <= 0) return oid
            prefix = prefix.substring(0, dot)
        }
    }
}
