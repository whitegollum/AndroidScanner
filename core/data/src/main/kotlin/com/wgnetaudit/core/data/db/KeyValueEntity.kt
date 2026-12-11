// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data.db

import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

/**
 * Almacén clave-valor dentro de la base de datos cifrada: caché de vulnerabilidades (D-21) y
 * ajustes sensibles como la clave de la API de NVD (FR-VULN-04).
 */
@Entity(tableName = "key_value")
data class KeyValueEntity(
    @PrimaryKey val key: String,
    val value: String,
    @ColumnInfo(name = "updated_at") val updatedAt: Long,
)

@Dao
interface KeyValueDao {
    @Query("SELECT * FROM key_value WHERE `key` = :key")
    suspend fun get(key: String): KeyValueEntity?

    @Query("SELECT * FROM key_value WHERE `key` = :key")
    fun observe(key: String): Flow<KeyValueEntity?>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun put(entity: KeyValueEntity)

    @Query("DELETE FROM key_value WHERE `key` = :key")
    suspend fun delete(key: String)

    @Query("DELETE FROM key_value WHERE `key` LIKE :prefix || '%'")
    suspend fun deleteByPrefix(prefix: String)
}
