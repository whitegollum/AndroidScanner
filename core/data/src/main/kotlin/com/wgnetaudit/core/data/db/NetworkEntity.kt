// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Red auditada (SPEC-001 §7.1, tabla `Network`). Se identifica por BSSID del gateway + SSID (ETH-02).
 */
@Entity(
    tableName = "network",
    indices = [Index(value = ["ssid", "bssid"], unique = true)],
)
data class NetworkEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ssid: String,
    val bssid: String,
    val cidr: String,
    @ColumnInfo(name = "gateway_ip") val gatewayIp: String?,
    @ColumnInfo(name = "first_seen") val firstSeen: Long,
    @ColumnInfo(name = "last_seen") val lastSeen: Long,
    /** Momento en que el usuario confirmó que la red es suya o tiene permiso (ETH-02); nulo si no. */
    @ColumnInfo(name = "authorized_at") val authorizedAt: Long?,
    val label: String?,
)
