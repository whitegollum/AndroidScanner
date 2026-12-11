// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data.db

import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Upsert
import kotlinx.coroutines.flow.Flow

/**
 * Escaneo guardado (SPEC-001 §7.1 `ScanSession`, D-30): columnas para listar el historial sin
 * deserializar nada, y la instantánea completa en JSON dentro de la BD cifrada.
 */
@Entity(tableName = "scan_session", indices = [Index("network_key", "started_at")])
data class ScanSessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    @ColumnInfo(name = "network_key") val networkKey: String,
    @ColumnInfo(name = "started_at") val startedAt: Long,
    @ColumnInfo(name = "finished_at") val finishedAt: Long?,
    val status: String,
    val score: Int?,
    val grade: String?,
    @ColumnInfo(name = "host_count") val hostCount: Int,
    val critical: Int,
    val high: Int,
    val medium: Int,
    val low: Int,
    val info: Int,
    val target: String,
    @ColumnInfo(name = "checkpoint_phase") val checkpointPhase: String?,
    @ColumnInfo(name = "request_json") val requestJson: String,
    @ColumnInfo(name = "snapshot_json") val snapshotJson: String?,
)

/** Fila del historial sin las columnas grandes. */
data class ScanSessionRow(
    val id: Long,
    @ColumnInfo(name = "network_key") val networkKey: String,
    @ColumnInfo(name = "started_at") val startedAt: Long,
    @ColumnInfo(name = "finished_at") val finishedAt: Long?,
    val status: String,
    val score: Int?,
    val grade: String?,
    @ColumnInfo(name = "host_count") val hostCount: Int,
    val critical: Int,
    val high: Int,
    val medium: Int,
    val low: Int,
    val info: Int,
    val target: String,
    @ColumnInfo(name = "checkpoint_phase") val checkpointPhase: String?,
)

@Dao
interface ScanSessionDao {
    @Query(
        "SELECT id, network_key, started_at, finished_at, status, score, grade, host_count, critical, high, medium, low, info, " +
            "target, checkpoint_phase FROM scan_session WHERE network_key = :networkKey ORDER BY started_at DESC",
    )
    fun observeByNetwork(networkKey: String): Flow<List<ScanSessionRow>>

    @Query(
        "SELECT id, network_key, started_at, finished_at, status, score, grade, host_count, critical, high, medium, low, info, " +
            "target, checkpoint_phase FROM scan_session WHERE id = :id",
    )
    suspend fun row(id: Long): ScanSessionRow?

    @Query("SELECT snapshot_json FROM scan_session WHERE id = :id")
    suspend fun snapshotJson(id: Long): String?

    @Query("SELECT request_json FROM scan_session WHERE id = :id")
    suspend fun requestJson(id: Long): String?

    @Insert
    suspend fun insert(entity: ScanSessionEntity): Long

    @Query(
        "UPDATE scan_session SET status = :status, finished_at = :finishedAt, score = :score, grade = :grade, host_count = :hostCount, " +
            "critical = :critical, high = :high, medium = :medium, low = :low, info = :info, checkpoint_phase = :phase, " +
            "snapshot_json = :snapshot WHERE id = :id",
    )
    suspend fun update(
        id: Long, status: String, finishedAt: Long?, score: Int?, grade: String?, hostCount: Int,
        critical: Int, high: Int, medium: Int, low: Int, info: Int, phase: String?, snapshot: String,
    )

    @Query("UPDATE scan_session SET status = 'INTERRUPTED' WHERE status = 'RUNNING'")
    suspend fun markRunningAsInterrupted(): Int

    @Query(
        "SELECT id, network_key, started_at, finished_at, status, score, grade, host_count, critical, high, medium, low, info, " +
            "target, checkpoint_phase FROM scan_session WHERE network_key = :networkKey AND status = 'INTERRUPTED' " +
            "ORDER BY started_at DESC LIMIT 1",
    )
    suspend fun latestInterrupted(networkKey: String): ScanSessionRow?

    @Query("DELETE FROM scan_session WHERE id = :id")
    suspend fun delete(id: Long)

    @Query("DELETE FROM scan_session")
    suspend fun deleteAll()
}

/** Inventario de dispositivos por red (FR-DISC-06), identificados por identidad estable (§7.3). */
@Entity(tableName = "known_device", primaryKeys = ["network_key", "identity"])
data class KnownDeviceEntity(
    @ColumnInfo(name = "network_key") val networkKey: String,
    val identity: String,
    val label: String?,
    val trusted: Boolean,
    @ColumnInfo(name = "first_seen") val firstSeen: Long,
    @ColumnInfo(name = "last_seen") val lastSeen: Long,
    @ColumnInfo(name = "last_ip") val lastIp: String?,
    @ColumnInfo(name = "last_name") val lastName: String?,
    @ColumnInfo(name = "device_type") val deviceType: String,
    /** M15 (D-54): última MAC conocida, para Wake-on-LAN. */
    @ColumnInfo(name = "last_mac") val lastMac: String? = null,
)

@Dao
interface KnownDeviceDao {
    @Query("SELECT * FROM known_device WHERE network_key = :networkKey ORDER BY last_seen DESC")
    fun observe(networkKey: String): Flow<List<KnownDeviceEntity>>

    @Query("SELECT * FROM known_device WHERE network_key = :networkKey")
    suspend fun all(networkKey: String): List<KnownDeviceEntity>

    @Upsert
    suspend fun upsert(entities: List<KnownDeviceEntity>)

    @Query("UPDATE known_device SET label = :label WHERE network_key = :networkKey AND identity = :identity")
    suspend fun setLabel(networkKey: String, identity: String, label: String?)

    @Query("UPDATE known_device SET trusted = :trusted WHERE network_key = :networkKey AND identity = :identity")
    suspend fun setTrusted(networkKey: String, identity: String, trusted: Boolean)

    @Query("UPDATE known_device SET last_mac = :mac WHERE network_key = :networkKey AND identity = :identity")
    suspend fun setMac(networkKey: String, identity: String, mac: String?)

    @Query("DELETE FROM known_device")
    suspend fun deleteAll()
}
