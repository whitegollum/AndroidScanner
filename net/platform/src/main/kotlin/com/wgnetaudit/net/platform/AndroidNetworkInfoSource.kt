// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import com.wgnetaudit.core.model.network.NetworkState
import com.wgnetaudit.core.model.network.Transport
import com.wgnetaudit.core.model.network.WifiDetailsAvailability
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.distinctUntilChanged
import javax.inject.Inject

/**
 * Implementación basada en `ConnectivityManager.registerDefaultNetworkCallback`.
 *
 * - API 31+: los datos de la Wi-Fi llegan en `NetworkCapabilities.transportInfo`; para que el sistema
 *   no oculte SSID/BSSID el callback se registra con `FLAG_INCLUDE_LOCATION_INFO`.
 * - API 29–30: se usa `WifiManager.connectionInfo` (obsoleto, pero es la única vía).
 */
class AndroidNetworkInfoSource @Inject constructor(
    @ApplicationContext private val context: Context,
    private val locationAccess: LocationAccess,
) : NetworkInfoSource {

    private val connectivityManager: ConnectivityManager =
        requireNotNull(ContextCompat.getSystemService(context, ConnectivityManager::class.java))

    private val wifiManager: WifiManager? =
        ContextCompat.getSystemService(context.applicationContext, WifiManager::class.java)

    override fun observe(): Flow<NetworkState> = callbackFlow {
        var capabilities: NetworkCapabilities? = null
        var linkProperties: LinkProperties? = null

        fun publish() {
            trySend(buildState(capabilities, linkProperties))
        }

        val callback = createCallback(
            onCapabilities = { capabilities = it; publish() },
            onLinkProperties = { linkProperties = it; publish() },
            onLost = { capabilities = null; linkProperties = null; publish() },
        )

        // Estado inicial inmediato (CA de FR-NET-01: < 1 s), antes de que llegue el primer callback.
        connectivityManager.activeNetwork?.let { network ->
            capabilities = connectivityManager.getNetworkCapabilities(network)
            linkProperties = connectivityManager.getLinkProperties(network)
        }
        publish()

        connectivityManager.registerDefaultNetworkCallback(callback)
        awaitClose { connectivityManager.unregisterNetworkCallback(callback) }
    }.conflate().distinctUntilChanged()

    private fun createCallback(
        onCapabilities: (NetworkCapabilities) -> Unit,
        onLinkProperties: (LinkProperties) -> Unit,
        onLost: () -> Unit,
    ): ConnectivityManager.NetworkCallback {
        val handlers = CallbackHandlers(onCapabilities, onLinkProperties, onLost)
        // El constructor con flags solo existe desde API 31; en 29–30 se usa el constructor sin argumentos.
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val flags = if (locationAccess.hasFineLocationPermission()) {
                ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO
            } else {
                0
            }
            FlaggedCallback(flags, handlers)
        } else {
            PlainCallback(handlers)
        }
    }

    private class CallbackHandlers(
        val onCapabilities: (NetworkCapabilities) -> Unit,
        val onLinkProperties: (LinkProperties) -> Unit,
        val onLost: () -> Unit,
    )

    private class PlainCallback(private val h: CallbackHandlers) : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = h.onCapabilities(caps)
        override fun onLinkPropertiesChanged(network: Network, props: LinkProperties) = h.onLinkProperties(props)
        override fun onLost(network: Network) = h.onLost()
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private class FlaggedCallback(flags: Int, private val h: CallbackHandlers) :
        ConnectivityManager.NetworkCallback(flags) {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = h.onCapabilities(caps)
        override fun onLinkPropertiesChanged(network: Network, props: LinkProperties) = h.onLinkProperties(props)
        override fun onLost(network: Network) = h.onLost()
    }

    private fun buildState(caps: NetworkCapabilities?, props: LinkProperties?): NetworkState {
        if (caps == null) return NetworkState.Disconnected

        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return NetworkState.NonWifi(Transport.VPN)
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            val transport = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Transport.CELLULAR
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Transport.ETHERNET
                caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> Transport.BLUETOOTH
                else -> Transport.OTHER
            }
            return NetworkState.NonWifi(transport)
        }

        val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        val link = LinkInfoMapper.map(props, metered)
        val availability = wifiDetailsAvailability()
        val wifiInfo = currentWifiInfo(caps)
        return NetworkState.Wifi(
            link = link,
            wifi = wifiInfo?.let(WifiInfoMapper::map),
            wifiDetailsAvailability = if (wifiInfo == null) WifiDetailsAvailability.UNAVAILABLE else availability,
        )
    }

    private fun wifiDetailsAvailability(): WifiDetailsAvailability = when {
        !locationAccess.hasFineLocationPermission() -> WifiDetailsAvailability.MISSING_LOCATION_PERMISSION
        !locationAccess.isLocationEnabled() -> WifiDetailsAvailability.LOCATION_DISABLED
        else -> WifiDetailsAvailability.AVAILABLE
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun currentWifiInfo(caps: NetworkCapabilities): WifiInfo? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            caps.transportInfo as? WifiInfo
        } else {
            wifiManager?.connectionInfo
        }
}
