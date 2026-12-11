// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.AddressScope
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.core.model.discovery.DiscoveryMethod
import com.wgnetaudit.scan.discovery.codec.SsdpCodec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.net.URI

/**
 * Descubrimiento SSDP/UPnP (FR-DISC-03): M-SEARCH multicast y descarga del XML de descripción
 * de cada dispositivo que responde.
 */
class SsdpDiscoverer(
    private val httpGet: (url: String, timeoutMs: Int) -> String? = MiniHttpClient::get,
) {
    fun discover(scope: AddressScope, profile: TimingProfile): Flow<DiscoveryHit> = channelFlow {
        val fetches = Semaphore(MAX_PARALLEL_FETCHES)
        val fetched = mutableSetOf<String>()

        withContext(Dispatchers.IO) {
            UdpSession().use { session ->
                val search = SsdpCodec.encodeSearch(mxSeconds = MX_SECONDS)
                repeat(SEARCH_REPEATS) { session.send(search, GROUP, SsdpCodec.PORT) }
                session.deadlineNanos = UdpSession.deadlineIn(profile.passiveWindowMs)

                session.receiveUntilDeadline { source, data, length ->
                    if (source !in scope) return@receiveUntilDeadline
                    val response = SsdpCodec.decodeResponse(data, length) ?: return@receiveUntilDeadline
                    send(DiscoveryHit.Alive(source, DiscoveryMethod.SSDP))

                    val location = response.location ?: return@receiveUntilDeadline
                    if (!isSafeLocation(location, source) || fetched.size >= MAX_FETCHES || !fetched.add(location)) {
                        return@receiveUntilDeadline
                    }
                    launch(Dispatchers.IO) {
                        fetches.withPermit {
                            val xml = httpGet(location, profile.connectTimeoutMs * 3) ?: return@withPermit
                            SsdpCodec.parseDeviceDescription(xml, response.server)?.let { send(DiscoveryHit.Upnp(source, it)) }
                        }
                    }
                }
            }
        }
    }

    internal companion object {
        val GROUP: InetAddress = InetAddress.getByName(SsdpCodec.MULTICAST_ADDRESS)
        private const val MX_SECONDS = 2
        private const val SEARCH_REPEATS = 2
        private const val MAX_FETCHES = 32
        private const val MAX_PARALLEL_FETCHES = 4

        /**
         * Solo se descarga la descripción si la URL apunta al mismo equipo que respondió: un dispositivo
         * malicioso no puede hacer que la app se conecte a Internet ni a otro host.
         */
        fun isSafeLocation(location: String, source: Ipv4Address): Boolean = try {
            val uri = URI(location)
            uri.scheme.equals("http", ignoreCase = true) && Ipv4Address.parseOrNull(uri.host.orEmpty()) == source
        } catch (_: Exception) {
            false
        }
    }
}
