// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.device.usbserial

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import com.hoho.android.usbserial.driver.CdcAcmSerialDriver
import com.hoho.android.usbserial.driver.UsbSerialDriver
import com.hoho.android.usbserial.driver.UsbSerialPort
import com.hoho.android.usbserial.driver.UsbSerialProber
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.coroutines.resume

/** Implementación sobre `UsbManager` y los drivers de usb-serial-for-android (D-B02). */
@Singleton
internal class AndroidUsbSerialPorts @Inject constructor(
    @param:ApplicationContext private val context: Context,
) : UsbSerialPorts {

    private val io: CoroutineDispatcher = Dispatchers.IO
    private val usb: UsbManager? = context.getSystemService(UsbManager::class.java)

    /** Tabla por defecto de la librería más la placa Bruce objetivo (D-B06). */
    private val prober = UsbSerialProber(
        UsbSerialProber.getDefaultProbeTable().addProduct(
            UsbSerialDevice.ESPRESSIF_VID,
            UsbSerialDevice.ESPRESSIF_CDC_PID,
            CdcAcmSerialDriver::class.java,
        ),
    )

    override val hostSupported: Boolean
        get() = usb != null && context.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)

    override fun devices(): Flow<List<UsbSerialDevice>> = callbackFlow {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                trySend(snapshot())
            }
        }
        val filter = IntentFilter().apply {
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        // Difusiones protegidas del sistema: llegan aunque el receptor no se exporte.
        ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        trySend(snapshot())
        awaitClose { context.unregisterReceiver(receiver) }
    }

    override fun hasPermission(device: UsbSerialDevice): Boolean =
        find(device)?.let { usb?.hasPermission(it) } == true

    override suspend fun requestPermission(device: UsbSerialDevice): Boolean {
        val manager = usb ?: return false
        val usbDevice = find(device) ?: throw UsbDeviceGoneException()
        if (manager.hasPermission(usbDevice)) return true
        return suspendCancellableCoroutine { cont ->
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    val answered = IntentCompat.getParcelableExtra(intent, UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
                    if (answered != null && answered.deviceName != device.name) return
                    runCatching { context.unregisterReceiver(this) }
                    if (cont.isActive) cont.resume(intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false))
                }
            }
            ContextCompat.registerReceiver(context, receiver, IntentFilter(ACTION_USB_PERMISSION), ContextCompat.RECEIVER_NOT_EXPORTED)
            cont.invokeOnCancellation { runCatching { context.unregisterReceiver(receiver) } }
            val intent = Intent(ACTION_USB_PERMISSION).setPackage(context.packageName)
            // El sistema añade los extras a la respuesta: en Android 12+ el PendingIntent debe ser mutable.
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
            manager.requestPermission(usbDevice, PendingIntent.getBroadcast(context, 0, intent, flags))
        }
    }

    override suspend fun open(device: UsbSerialDevice, config: SerialConfig): SerialConnection = withContext(io) {
        val manager = usb ?: throw UsbDeviceGoneException()
        val usbDevice = find(device) ?: throw UsbDeviceGoneException()
        if (!manager.hasPermission(usbDevice)) throw UsbPermissionDeniedException()
        val driver = prober.probeDevice(usbDevice) ?: throw UnsupportedUsbDeviceException(device.vidPid)
        // En el compuesto CDC + JTAG del ESP32 el driver solo expone la interfaz de datos CDC.
        val port = driver.ports.firstOrNull() ?: throw UnsupportedUsbDeviceException(device.vidPid)
        val connection = manager.openDevice(usbDevice) ?: throw UsbPermissionDeniedException()
        try {
            port.open(connection)
            port.setParameters(config.baudRate, DATA_BITS, UsbSerialPort.STOPBITS_1, UsbSerialPort.PARITY_NONE)
            // Algunos puentes no admiten las líneas de control; no impide usar la conexión.
            runCatching {
                port.dtr = config.dtr
                port.rts = config.rts
            }
        } catch (e: IOException) {
            runCatching { port.close() }
            runCatching { connection.close() }
            throw e
        }
        PortConnection(device.copy(supported = true), port, io)
    }

    private fun find(device: UsbSerialDevice): UsbDevice? = usb?.deviceList?.get(device.name)

    private fun snapshot(): List<UsbSerialDevice> =
        usb?.deviceList?.values.orEmpty().map { it.toModel(prober.probeDevice(it)) }.sortedBy { it.name }

    private fun UsbDevice.toModel(driver: UsbSerialDriver?) = UsbSerialDevice(
        name = deviceName,
        vendorId = vendorId,
        productId = productId,
        productName = runCatching { productName }.getOrNull(),
        manufacturerName = runCatching { manufacturerName }.getOrNull(),
        supported = driver != null && driver.ports.isNotEmpty(),
    )

    private companion object {
        const val ACTION_USB_PERMISSION = "com.wgnetaudit.device.usbserial.USB_PERMISSION"
        const val DATA_BITS = 8
    }
}

/** Lectura bloqueante con tiempo de espera corto en un hilo de E/S, para poder cancelarla. */
private class PortConnection(
    override val device: UsbSerialDevice,
    private val port: UsbSerialPort,
    private val io: CoroutineDispatcher,
) : SerialConnection {

    @Volatile private var closed = false

    override val incoming: Flow<ByteArray> = flow {
        val size = port.readEndpoint?.maxPacketSize?.coerceAtLeast(MIN_BUFFER) ?: MIN_BUFFER
        val buffer = ByteArray(size)
        while (currentCoroutineContext().isActive && !closed) {
            val n = try {
                port.read(buffer, READ_TIMEOUT_MS)
            } catch (e: IOException) {
                if (closed) break
                throw UsbDeviceGoneException(e)
            }
            if (n > 0) emit(buffer.copyOf(n))
        }
    }.flowOn(io)

    override suspend fun write(bytes: ByteArray) = withContext(io) {
        if (closed) throw UsbDeviceGoneException()
        port.write(bytes, WRITE_TIMEOUT_MS)
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching { port.close() }
    }

    private companion object {
        const val READ_TIMEOUT_MS = 200
        const val WRITE_TIMEOUT_MS = 1_000
        const val MIN_BUFFER = 64
    }
}
