// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.device.usbserial

import kotlinx.coroutines.flow.Flow
import java.io.Closeable
import java.io.IOException

/** Dispositivo USB visto por el teléfono (SPEC-002 §6.1). [supported]: hay driver serie para él. */
data class UsbSerialDevice(
    /** Ruta del sistema (`/dev/bus/usb/001/002`); identifica el dispositivo mientras siga enchufado. */
    val name: String,
    val vendorId: Int,
    val productId: Int,
    val productName: String? = null,
    val manufacturerName: String? = null,
    val supported: Boolean = false,
) {
    /** `303A:1001`, como lo muestran las herramientas del sistema. */
    val vidPid: String get() = formatVidPid(vendorId, productId)

    /** Placa Bruce objetivo: ESP32-S3/C3 con USB-CDC nativo (D-B06). */
    val isEspressifNative: Boolean get() = vendorId == ESPRESSIF_VID && productId == ESPRESSIF_CDC_PID

    companion object {
        const val ESPRESSIF_VID = 0x303A
        const val ESPRESSIF_CDC_PID = 0x1001
    }
}

fun formatVidPid(vendorId: Int, productId: Int): String =
    "%04X:%04X".format(vendorId and 0xFFFF, productId and 0xFFFF)

/**
 * Parámetros de la línea serie (SPEC-002 §4): 115200 8N1 sin control de flujo por defecto.
 * [dtr] activo y [rts] inactivo: así el ESP32 con USB nativo envía su salida y no se reinicia al abrir.
 */
data class SerialConfig(
    val baudRate: Int = DEFAULT_BAUD,
    val dtr: Boolean = true,
    val rts: Boolean = false,
) {
    companion object {
        const val DEFAULT_BAUD = 115_200
    }
}

/** Conexión serie abierta. [incoming] admite un solo colector y termina con error si se desenchufa. */
interface SerialConnection : Closeable {
    val device: UsbSerialDevice
    val incoming: Flow<ByteArray>
    suspend fun write(bytes: ByteArray)
}

/** Transporte USB serie (SPEC-002 §4). */
interface UsbSerialPorts {
    /** El teléfono puede actuar como host USB (OTG). */
    val hostSupported: Boolean

    /** Dispositivos enchufados; se vuelve a emitir al enchufar o desenchufar. */
    fun devices(): Flow<List<UsbSerialDevice>>

    fun hasPermission(device: UsbSerialDevice): Boolean

    /** Muestra el diálogo del sistema y espera la respuesta. */
    suspend fun requestPermission(device: UsbSerialDevice): Boolean

    /** Abre el primer puerto serie del dispositivo. Exige permiso concedido. */
    suspend fun open(device: UsbSerialDevice, config: SerialConfig = SerialConfig()): SerialConnection
}

class UsbPermissionDeniedException : IOException("USB permission denied")

class UnsupportedUsbDeviceException(vidPid: String) : IOException("No serial driver for $vidPid")

class UsbDeviceGoneException(cause: Throwable? = null) : IOException("USB device unplugged", cause)
