// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.app.scan

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.wgnetaudit.app.MainActivity
import com.wgnetaudit.app.R
import com.wgnetaudit.scan.engine.ScanController
import com.wgnetaudit.scan.engine.ScanState
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.sample
import kotlinx.coroutines.flow.takeWhile
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * Mantiene vivo el proceso durante un escaneo (SPEC-001 PLT-09, PLT-10): servicio en primer plano
 * de tipo `dataSync` con notificación de progreso y botón de cancelar. Se detiene solo al terminar.
 */
@AndroidEntryPoint
class ScanForegroundService : Service() {

    @Inject lateinit var controller: ScanController

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var observing = false

    override fun onBind(intent: Intent?): IBinder? = null

    @OptIn(FlowPreview::class)
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_CANCEL) {
            controller.cancel()
            return START_NOT_STICKY
        }
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildNotification(controller.state.value),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
        )
        if (!observing) {
            observing = true
            scope.launch {
                controller.state
                    .takeWhile { it.isRunning }
                    .sample(UPDATE_INTERVAL_MS)
                    .collect { notify(it) }
                // takeWhile corta en el primer estado no "en curso": el escaneo ha terminado.
                controller.state.first { !it.isRunning }
                stopSelfCleanly()
            }
        }
        return START_NOT_STICKY
    }

    /** Android 15+: límite de tiempo de los servicios `dataSync`. Se cancela el escaneo en lugar de morir. */
    override fun onTimeout(startId: Int, fgsType: Int) {
        controller.cancel()
        stopSelfCleanly()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun stopSelfCleanly() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun notify(state: ScanState) {
        val manager = NotificationManagerCompat.from(this)
        if (manager.areNotificationsEnabled()) {
            try {
                manager.notify(NOTIFICATION_ID, buildNotification(state))
            } catch (_: SecurityException) {
                // Permiso de notificaciones retirado durante el escaneo: el servicio sigue igual.
            }
        }
    }

    private fun buildNotification(state: ScanState): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val cancel = PendingIntent.getService(
            this,
            1,
            Intent(this, ScanForegroundService::class.java).setAction(ACTION_CANCEL),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val hosts = state.hosts.size
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_scan)
            .setContentTitle(getString(R.string.scan_notification_title))
            .setContentText(resources.getQuantityString(R.plurals.scan_notification_text, hosts, hosts))
            .setProgress(PROGRESS_MAX, (state.progress * PROGRESS_MAX).toInt(), state.progress <= 0f)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setContentIntent(open)
            .addAction(0, getString(R.string.scan_notification_cancel), cancel)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "scan"
        private const val NOTIFICATION_ID = 1
        private const val ACTION_CANCEL = "com.wgnetaudit.app.action.CANCEL_SCAN"
        private const val UPDATE_INTERVAL_MS = 1_000L
        private const val PROGRESS_MAX = 100

        fun createChannel(context: Context) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.scan_notification_channel),
                NotificationManager.IMPORTANCE_LOW,
            )
            ContextCompat.getSystemService(context, NotificationManager::class.java)?.createNotificationChannel(channel)
        }

        /** Arranca el servicio; si el sistema no lo permite (app en segundo plano), el escaneo sigue sin él. */
        fun start(context: Context) {
            try {
                ContextCompat.startForegroundService(context, Intent(context, ScanForegroundService::class.java))
            } catch (_: IllegalStateException) {
                // ForegroundServiceStartNotAllowedException (API 31+) hereda de IllegalStateException.
            } catch (_: SecurityException) {
                // Permiso de servicio en primer plano no concedido.
            }
        }
    }
}
