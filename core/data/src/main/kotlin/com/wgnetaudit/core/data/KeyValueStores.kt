// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data

import com.wgnetaudit.core.data.db.KeyValueEntity
import com.wgnetaudit.core.data.db.WgDatabase
import com.wgnetaudit.core.model.audit.AcceptedRisks
import com.wgnetaudit.core.model.settings.SecretSettings
import com.wgnetaudit.intel.vulndb.CachedValue
import com.wgnetaudit.intel.vulndb.VulnCache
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

/** Caché de vulnerabilidades en la base de datos cifrada (FR-VULN-03). */
@Singleton
class RoomVulnCache @Inject constructor(private val database: Lazy<WgDatabase>) : VulnCache {
    override suspend fun get(key: String): CachedValue? = withContext(Dispatchers.IO) {
        database.get().keyValueDao().get(PREFIX + key)?.let { CachedValue(it.value, it.updatedAt) }
    }

    override suspend fun put(key: String, value: String) = withContext(Dispatchers.IO) {
        database.get().keyValueDao().put(KeyValueEntity(PREFIX + key, value, System.currentTimeMillis()))
    }

    private companion object {
        const val PREFIX = "vuln:"
    }
}

/** Riesgos aceptados (FR-RISK-04): clave del hallazgo → motivo, en un único valor con separadores de control. */
@Singleton
class RoomAcceptedRisks @Inject constructor(private val database: Lazy<WgDatabase>) : AcceptedRisks {
    @OptIn(ExperimentalCoroutinesApi::class)
    override val accepted: Flow<Map<String, String>> =
        flow { emit(database.get().keyValueDao()) }
            .flowOn(Dispatchers.IO)
            .flatMapLatest { dao -> dao.observe(KEY) }
            .map { decode(it?.value) }

    override suspend fun accept(findingKey: String, reason: String) = update { it + (findingKey to reason.ifBlank { "-" }) }

    override suspend fun revoke(findingKey: String) = update { it - findingKey }

    private suspend fun update(change: (Map<String, String>) -> Map<String, String>) = withContext(Dispatchers.IO) {
        val dao = database.get().keyValueDao()
        val next = change(decode(dao.get(KEY)?.value))
        dao.put(KeyValueEntity(KEY, encode(next), System.currentTimeMillis()))
    }

    private companion object {
        const val KEY = "audit:accepted_risks"
        private const val SEP_ENTRY = '\u001E'
        private const val SEP_FIELD = '\u001F'

        fun encode(map: Map<String, String>) = map.entries.joinToString(SEP_ENTRY.toString()) { "${it.key}$SEP_FIELD${it.value}" }

        fun decode(text: String?): Map<String, String> = text.orEmpty().split(SEP_ENTRY).mapNotNull { entry ->
            val i = entry.indexOf(SEP_FIELD)
            if (i <= 0) null else entry.substring(0, i) to entry.substring(i + 1)
        }.toMap()
    }
}

@Singleton
class RoomSecretSettings @Inject constructor(private val database: Lazy<WgDatabase>) : SecretSettings {
    override suspend fun nvdApiKey(): String? = withContext(Dispatchers.IO) {
        database.get().keyValueDao().get(NVD_KEY)?.value?.takeIf { it.isNotBlank() }
    }

    override suspend fun setNvdApiKey(key: String?) = withContext(Dispatchers.IO) {
        val dao = database.get().keyValueDao()
        val clean = key?.trim().orEmpty()
        if (clean.isEmpty()) dao.delete(NVD_KEY) else dao.put(KeyValueEntity(NVD_KEY, clean, System.currentTimeMillis()))
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    override val hasNvdApiKey: Flow<Boolean> =
        flow { emit(database.get().keyValueDao()) }
            .flowOn(Dispatchers.IO)
            .flatMapLatest { dao -> dao.observe(NVD_KEY) }
            .map { !it?.value.isNullOrBlank() }

    private companion object {
        const val NVD_KEY = "settings:nvd_api_key"
    }
}
