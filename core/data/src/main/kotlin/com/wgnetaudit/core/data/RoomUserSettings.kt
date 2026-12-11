// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data

import com.wgnetaudit.core.data.db.KeyValueEntity
import com.wgnetaudit.core.data.db.WgDatabase
import com.wgnetaudit.core.model.settings.ScanSettings
import com.wgnetaudit.core.model.settings.UserSettings
import dagger.Lazy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import javax.inject.Inject
import javax.inject.Singleton

/** Ajustes en la BD cifrada (tabla clave-valor). */
@Singleton
class RoomUserSettings @Inject constructor(private val database: Lazy<WgDatabase>) : UserSettings {
    private val json = Json { ignoreUnknownKeys = true }

    @OptIn(ExperimentalCoroutinesApi::class)
    override val scan: Flow<ScanSettings> =
        flow { emit(database.get().keyValueDao()) }.flowOn(Dispatchers.IO)
            .flatMapLatest { it.observe(KEY) }
            .map { entity -> entity?.value?.let { runCatching { json.decodeFromString(ScanSettings.serializer(), it) }.getOrNull() } ?: ScanSettings() }

    override suspend fun update(change: (ScanSettings) -> ScanSettings) = withContext(Dispatchers.IO) {
        val dao = database.get().keyValueDao()
        val current = dao.get(KEY)?.value?.let { runCatching { json.decodeFromString(ScanSettings.serializer(), it) }.getOrNull() } ?: ScanSettings()
        dao.put(KeyValueEntity(KEY, json.encodeToString(ScanSettings.serializer(), change(current)), System.currentTimeMillis()))
    }

    override suspend fun clearAllData() = withContext(Dispatchers.IO) {
        val db = database.get()
        db.scanSessionDao().deleteAll()
        db.knownDeviceDao().deleteAll()
        db.keyValueDao().deleteByPrefix("vuln:")
        db.keyValueDao().delete("audit:accepted_risks")
        db.keyValueDao().deleteByPrefix(RoomBruceSettings.PREFIX)
    }

    private companion object {
        const val KEY = "settings:scan"
    }
}
