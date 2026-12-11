// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.data.db.NetworkEntity
import com.wgnetaudit.core.data.db.WgDatabase
import com.wgnetaudit.core.model.network.NetworkAuthorizations
import com.wgnetaudit.core.model.network.NetworkKey
import dagger.Lazy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Autorizaciones guardadas en la base de datos cifrada. La base de datos se abre de forma perezosa
 * y fuera del hilo principal: abrirla implica leer la clave del Keystore (NFR-02).
 */
@Singleton
class RoomNetworkAuthorizations @Inject constructor(
    private val database: Lazy<WgDatabase>,
) : NetworkAuthorizations {

    override suspend fun isAuthorized(key: NetworkKey): Boolean = withContext(Dispatchers.IO) {
        database.get().networkDao().find(key.ssid, key.bssid)?.authorizedAt != null
    }

    override suspend fun authorize(key: NetworkKey, subnet: Ipv4Cidr, gateway: Ipv4Address?) {
        withContext(Dispatchers.IO) {
            val dao = database.get().networkDao()
            val now = System.currentTimeMillis()
            val existing = dao.find(key.ssid, key.bssid)
            if (existing == null) {
                dao.insert(
                    NetworkEntity(
                        ssid = key.ssid,
                        bssid = key.bssid,
                        cidr = subnet.toString(),
                        gatewayIp = gateway?.toString(),
                        firstSeen = now,
                        lastSeen = now,
                        authorizedAt = now,
                        label = null,
                    ),
                )
            } else {
                dao.touch(existing.id, now, subnet.toString(), gateway?.toString())
                dao.setAuthorizedAt(existing.id, now)
            }
        }
    }
}
