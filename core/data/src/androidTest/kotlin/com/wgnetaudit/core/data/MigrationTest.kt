// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data

import androidx.room.testing.MigrationTestHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.wgnetaudit.core.data.db.WgDatabase
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** La actualización de M3 a M4 (versión 1 → 2) conserva las redes autorizadas y crea la tabla clave-valor. */
@RunWith(AndroidJUnit4::class)
class MigrationTest {
    @get:Rule
    val helper = MigrationTestHelper(InstrumentationRegistry.getInstrumentation(), WgDatabase::class.java)

    @Test
    fun migra_de_1_a_2() {
        helper.createDatabase(DB, 1).use { db ->
            db.execSQL(
                "INSERT INTO network (ssid, bssid, cidr, gateway_ip, first_seen, last_seen, authorized_at, label) " +
                    "VALUES ('MiCasa', 'aa:bb:cc:dd:ee:ff', '192.168.1.0/24', '192.168.1.1', 1, 2, 3, NULL)",
            )
        }
        helper.runMigrationsAndValidate(DB, 2, true, WgDatabase.MIGRATION_1_2).use { db ->
            db.query("SELECT authorized_at FROM network WHERE ssid = 'MiCasa'").use { c ->
                c.moveToFirst()
                assertEquals(3L, c.getLong(0))
            }
            db.execSQL("INSERT INTO key_value (`key`, value, updated_at) VALUES ('k', 'v', 1)")
        }
    }

    @Test
    fun migra_de_2_a_3() {
        helper.createDatabase(DB3, 2).use { db ->
            db.execSQL("INSERT INTO key_value (`key`, value, updated_at) VALUES ('settings:nvd_api_key', 'x', 1)")
        }
        helper.runMigrationsAndValidate(DB3, 3, true).use { db ->
            db.query("SELECT value FROM key_value").use { c -> c.moveToFirst(); assertEquals("x", c.getString(0)) }
            db.execSQL("INSERT INTO known_device (network_key, identity, label, trusted, first_seen, last_seen, last_ip, last_name, device_type) VALUES ('n','gateway',NULL,0,1,1,NULL,NULL,'ROUTER')")
        }
    }

    private companion object {
        const val DB3 = "migration-test-3.db"
        const val DB = "migration-test.db"
    }
}
