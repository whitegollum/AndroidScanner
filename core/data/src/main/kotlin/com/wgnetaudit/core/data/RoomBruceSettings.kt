// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data

import com.wgnetaudit.core.data.db.KeyValueEntity
import com.wgnetaudit.core.data.db.WgDatabase
import com.wgnetaudit.interact.bruce.BruceSettings
import com.wgnetaudit.interact.bruce.BruceSettingsStore
import dagger.Lazy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

/** Ajustes de la consola Bruce (SPEC-002 MB-2) en la tabla clave-valor cifrada. */
@Singleton
class RoomBruceSettings @Inject constructor(private val database: Lazy<WgDatabase>) : BruceSettingsStore {
    @OptIn(ExperimentalCoroutinesApi::class)
    override val settings: Flow<BruceSettings> =
        flow { emit(database.get().keyValueDao()) }.flowOn(Dispatchers.IO)
            .flatMapLatest { it.observe(KEY) }
            .map { BruceSettings.decode(it?.value) }

    override suspend fun update(change: (BruceSettings) -> BruceSettings) = withContext(Dispatchers.IO) {
        val dao = database.get().keyValueDao()
        val next = change(BruceSettings.decode(dao.get(KEY)?.value)).sanitized()
        dao.put(KeyValueEntity(KEY, BruceSettings.encode(next), System.currentTimeMillis()))
    }

    companion object {
        const val PREFIX = "bruce:"
        private const val KEY = "${PREFIX}settings"
    }
}
