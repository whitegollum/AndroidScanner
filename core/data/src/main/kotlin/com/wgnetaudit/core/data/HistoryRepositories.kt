// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data

import com.wgnetaudit.core.data.db.KnownDeviceEntity
import com.wgnetaudit.core.data.db.ScanSessionEntity
import com.wgnetaudit.core.data.db.ScanSessionRow
import com.wgnetaudit.core.data.db.WgDatabase
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.audit.Grade
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.history.DeviceInventory
import com.wgnetaudit.core.model.history.KnownDevice
import com.wgnetaudit.core.model.history.ScanHistory
import com.wgnetaudit.core.model.history.ScanSnapshot
import com.wgnetaudit.core.model.history.SeenDevice
import com.wgnetaudit.core.model.history.SessionStatus
import com.wgnetaudit.core.model.history.SessionSummary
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

private val json = Json { ignoreUnknownKeys = true; encodeDefaults = false }

/** Historial de escaneos en la BD cifrada (FR-REP-01, §9.4). */
@Singleton
class RoomScanHistory @Inject constructor(private val database: Lazy<WgDatabase>) : ScanHistory {
    private suspend fun <T> dao(block: suspend (com.wgnetaudit.core.data.db.ScanSessionDao) -> T): T =
        withContext(Dispatchers.IO) { block(database.get().scanSessionDao()) }

    @OptIn(ExperimentalCoroutinesApi::class)
    override fun sessions(networkKey: String): Flow<List<SessionSummary>> =
        flow { emit(database.get().scanSessionDao()) }.flowOn(Dispatchers.IO)
            .flatMapLatest { it.observeByNetwork(networkKey) }
            .map { rows -> rows.map { it.toSummary() } }

    override suspend fun summary(id: Long) = dao { it.row(id)?.toSummary() }

    override suspend fun snapshot(id: Long): ScanSnapshot? = dao { d ->
        d.snapshotJson(id)?.let { runCatching { json.decodeFromString(ScanSnapshot.serializer(), it) }.getOrNull() }
    }

    override suspend fun requestJson(id: Long): String? = dao { it.requestJson(id) }

    override suspend fun begin(networkKey: String, target: String, startedAtMillis: Long, requestJson: String): Long = dao {
        it.insert(
            ScanSessionEntity(
                networkKey = networkKey, startedAt = startedAtMillis, finishedAt = null, status = SessionStatus.RUNNING.name,
                score = null, grade = null, hostCount = 0, critical = 0, high = 0, medium = 0, low = 0, info = 0,
                target = target, checkpointPhase = null, requestJson = requestJson, snapshotJson = null,
            ),
        )
    }

    override suspend fun checkpoint(id: Long, phase: String, snapshot: ScanSnapshot) =
        write(id, SessionStatus.RUNNING, phase, snapshot)

    override suspend fun finish(id: Long, status: SessionStatus, snapshot: ScanSnapshot) =
        write(id, status, null, snapshot)

    private suspend fun write(id: Long, status: SessionStatus, phase: String?, snapshot: ScanSnapshot) = dao { d ->
        val open = snapshot.findings.filter { !it.accepted }
        fun n(s: FindingSeverity) = open.count { it.severity == s }
        d.update(
            id = id, status = status.name, finishedAt = snapshot.finishedAtMillis, score = snapshot.score, grade = snapshot.grade?.name,
            hostCount = snapshot.hosts.size, critical = n(FindingSeverity.CRITICAL), high = n(FindingSeverity.HIGH),
            medium = n(FindingSeverity.MEDIUM), low = n(FindingSeverity.LOW), info = n(FindingSeverity.INFO), phase = phase,
            snapshot = json.encodeToString(ScanSnapshot.serializer(), snapshot),
        )
    }

    override suspend fun markRunningAsInterrupted(): Int = dao { it.markRunningAsInterrupted() }

    override suspend fun latestInterrupted(networkKey: String) = dao { it.latestInterrupted(networkKey)?.toSummary() }

    override suspend fun delete(id: Long) = dao { it.delete(id) }

    private fun ScanSessionRow.toSummary() = SessionSummary(
        id = id,
        networkKey = networkKey,
        startedAtMillis = startedAt,
        finishedAtMillis = finishedAt,
        status = runCatching { SessionStatus.valueOf(status) }.getOrDefault(SessionStatus.FAILED),
        score = score,
        grade = grade?.let { runCatching { Grade.valueOf(it) }.getOrNull() },
        hostCount = hostCount,
        counts = mapOf(
            FindingSeverity.CRITICAL to critical, FindingSeverity.HIGH to high, FindingSeverity.MEDIUM to medium,
            FindingSeverity.LOW to low, FindingSeverity.INFO to info,
        ),
        target = target,
        checkpointPhase = checkpointPhase,
    )
}

/** Inventario de dispositivos por red (FR-DISC-06). */
@Singleton
class RoomDeviceInventory @Inject constructor(private val database: Lazy<WgDatabase>) : DeviceInventory {
    @OptIn(ExperimentalCoroutinesApi::class)
    override fun devices(networkKey: String): Flow<List<KnownDevice>> =
        flow { emit(database.get().knownDeviceDao()) }.flowOn(Dispatchers.IO)
            .flatMapLatest { it.observe(networkKey) }
            .map { list -> list.map { it.toModel() } }

    override suspend fun knownIdentities(networkKey: String): Set<String> = withContext(Dispatchers.IO) {
        database.get().knownDeviceDao().all(networkKey).map { it.identity }.toSet()
    }

    override suspend fun recordSeen(networkKey: String, devices: List<SeenDevice>, nowMillis: Long) = withContext(Dispatchers.IO) {
        val dao = database.get().knownDeviceDao()
        val existing = dao.all(networkKey).associateBy { it.identity }
        dao.upsert(
            devices.map { seen ->
                val old = existing[seen.identity]
                KnownDeviceEntity(
                    networkKey = networkKey,
                    identity = seen.identity,
                    label = old?.label,
                    trusted = old?.trusted ?: false,
                    firstSeen = old?.firstSeen ?: nowMillis,
                    lastSeen = nowMillis,
                    lastIp = seen.ip,
                    lastName = seen.name ?: old?.lastName,
                    deviceType = seen.deviceType.name,
                    lastMac = seen.mac ?: old?.lastMac,
                )
            },
        )
    }

    override suspend fun setLabel(networkKey: String, identity: String, label: String?) = withContext(Dispatchers.IO) {
        database.get().knownDeviceDao().setLabel(networkKey, identity, label?.trim()?.ifEmpty { null })
    }

    override suspend fun setTrusted(networkKey: String, identity: String, trusted: Boolean) = withContext(Dispatchers.IO) {
        database.get().knownDeviceDao().setTrusted(networkKey, identity, trusted)
    }

    override suspend fun setMac(networkKey: String, identity: String, mac: String?) = withContext(Dispatchers.IO) {
        database.get().knownDeviceDao().setMac(networkKey, identity, mac)
    }

    private fun KnownDeviceEntity.toModel() = KnownDevice(
        networkKey, identity, label, trusted, firstSeen, lastSeen, lastIp, lastName,
        runCatching { DeviceType.valueOf(deviceType) }.getOrDefault(DeviceType.UNKNOWN),
        lastMac,
    )
}
