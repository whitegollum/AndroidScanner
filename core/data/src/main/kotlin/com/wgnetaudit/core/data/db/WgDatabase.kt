// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data.db

import androidx.room.AutoMigration
import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [NetworkEntity::class, KeyValueEntity::class, ScanSessionEntity::class, KnownDeviceEntity::class],
    version = 4,
    exportSchema = true,
    // M5b: historial e inventario (tablas nuevas; Room genera la migración a partir de los esquemas exportados).
    // M15: columna last_mac en known_device (D-54).
    autoMigrations = [AutoMigration(from = 2, to = 3), AutoMigration(from = 3, to = 4)],
)
abstract class WgDatabase : RoomDatabase() {
    abstract fun networkDao(): NetworkDao

    abstract fun keyValueDao(): KeyValueDao

    abstract fun scanSessionDao(): ScanSessionDao

    abstract fun knownDeviceDao(): KnownDeviceDao

    companion object {
        const val FILE_NAME = "wgnetaudit.db"

        /** M4: tabla clave-valor para la caché de vulnerabilidades y ajustes sensibles. */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `key_value` (`key` TEXT NOT NULL, `value` TEXT NOT NULL, " +
                        "`updated_at` INTEGER NOT NULL, PRIMARY KEY(`key`))",
                )
            }
        }
    }
}
