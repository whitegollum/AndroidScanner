// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface NetworkDao {
    @Query("SELECT * FROM network WHERE ssid = :ssid AND bssid = :bssid LIMIT 1")
    suspend fun find(ssid: String, bssid: String): NetworkEntity?

    @Query("SELECT * FROM network WHERE ssid = :ssid AND bssid = :bssid LIMIT 1")
    fun observe(ssid: String, bssid: String): Flow<NetworkEntity?>

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(network: NetworkEntity): Long

    @Query("UPDATE network SET last_seen = :lastSeen, cidr = :cidr, gateway_ip = :gatewayIp WHERE id = :id")
    suspend fun touch(id: Long, lastSeen: Long, cidr: String, gatewayIp: String?)

    @Query("UPDATE network SET authorized_at = :authorizedAt WHERE id = :id")
    suspend fun setAuthorizedAt(id: Long, authorizedAt: Long?)

    @Query("SELECT * FROM network ORDER BY last_seen DESC")
    fun observeAll(): Flow<List<NetworkEntity>>
}
