// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform

import android.content.Context
import android.net.wifi.WifiManager
import androidx.core.content.ContextCompat
import com.wgnetaudit.scan.discovery.MulticastLock
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject

/** `WifiManager.MulticastLock` mientras dura el descubrimiento; se libera siempre (PLT-08). */
class WifiMulticastLock @Inject constructor(
    @ApplicationContext private val context: Context,
) : MulticastLock {
    override fun acquire(): AutoCloseable {
        val wifi = ContextCompat.getSystemService(context.applicationContext, WifiManager::class.java)
            ?: return AutoCloseable { }
        val lock = wifi.createMulticastLock(TAG).apply {
            setReferenceCounted(false)
            acquire()
        }
        return AutoCloseable { if (lock.isHeld) lock.release() }
    }

    private companion object {
        const val TAG = "wgnetaudit-discovery"
    }
}
