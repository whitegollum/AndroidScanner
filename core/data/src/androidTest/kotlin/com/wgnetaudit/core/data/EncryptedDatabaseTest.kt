// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.wgnetaudit.core.data.crypto.DatabaseKeyProvider
import com.wgnetaudit.core.data.db.NetworkEntity
import com.wgnetaudit.core.data.db.WgDatabase
import kotlinx.coroutines.test.runTest
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/** Verifica NFR-06: la base de datos queda cifrada en disco y la clave es estable entre aperturas. */
@RunWith(AndroidJUnit4::class)
class EncryptedDatabaseTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val dbName = "test-encrypted.db"

    @Before
    fun setUp() {
        System.loadLibrary("sqlcipher")
        context.deleteDatabase(dbName)
    }

    @After
    fun tearDown() {
        context.deleteDatabase(dbName)
    }

    @Test
    fun laPassphraseEsEstable() {
        val provider = DatabaseKeyProvider(context)
        assertArrayEquals(provider.getOrCreatePassphrase(), provider.getOrCreatePassphrase())
        assertArrayEquals(provider.getOrCreatePassphrase(), DatabaseKeyProvider(context).getOrCreatePassphrase())
    }

    @Test
    fun elFicheroNoContieneTextoPlano() = runTest {
        val passphrase = DatabaseKeyProvider(context).getOrCreatePassphrase()
        val db = Room.databaseBuilder(context, WgDatabase::class.java, dbName)
            .openHelperFactory(SupportOpenHelperFactory(passphrase))
            .build()
        val marker = "SSID-MARCADOR-UNICO-1234"
        db.networkDao().insert(
            NetworkEntity(
                ssid = marker, bssid = "aa:bb:cc:dd:ee:ff", cidr = "192.168.1.0/24", gatewayIp = "192.168.1.1",
                firstSeen = 1, lastSeen = 1, authorizedAt = null, label = null,
            ),
        )
        assertEquals(marker, db.networkDao().find(marker, "aa:bb:cc:dd:ee:ff")?.ssid)
        db.close()

        val bytes = File(context.getDatabasePath(dbName).path).readBytes()
        assertFalse("Cabecera SQLite en claro", String(bytes, 0, 16, Charsets.ISO_8859_1).startsWith("SQLite format 3"))
        assertFalse("El SSID aparece en claro", String(bytes, Charsets.ISO_8859_1).contains(marker))
    }
}
