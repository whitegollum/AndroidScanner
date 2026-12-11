// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.app

import android.app.Application
import android.os.StrictMode
import com.wgnetaudit.app.di.ApplicationScope
import com.wgnetaudit.app.scan.ScanForegroundService
import com.wgnetaudit.app.scan.ScanRecorder
import com.wgnetaudit.scan.engine.ScanController
import dagger.hilt.android.HiltAndroidApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltAndroidApp
class WgNetAuditApp : Application() {

    @Inject lateinit var scanController: ScanController

    @Inject @ApplicationScope lateinit var appScope: CoroutineScope

    @Inject lateinit var scanRecorder: ScanRecorder

    override fun onCreate() {
        super.onCreate()
        if (BuildConfig.DEBUG) enableStrictMode()
        ScanForegroundService.createChannel(this)
        startServiceWhenScanning()
        scanRecorder.start()
    }

    /** Cada vez que empieza un escaneo se arranca el servicio en primer plano (PLT-09). */
    private fun startServiceWhenScanning() {
        appScope.launch {
            scanController.state
                .map { it.isRunning to it.startedAtMillis }
                .distinctUntilChanged()
                .collect { (running, _) -> if (running) ScanForegroundService.start(this@WgNetAuditApp) }
        }
    }

    /** NFR-02: en debug, cualquier I/O de disco o red en el hilo principal queda registrado. */
    private fun enableStrictMode() {
        StrictMode.setThreadPolicy(
            StrictMode.ThreadPolicy.Builder().detectAll().penaltyLog().build(),
        )
        StrictMode.setVmPolicy(
            StrictMode.VmPolicy.Builder()
                .detectLeakedClosableObjects()
                .detectLeakedSqlLiteObjects()
                .detectActivityLeaks()
                .penaltyLog()
                .build(),
        )
    }
}
