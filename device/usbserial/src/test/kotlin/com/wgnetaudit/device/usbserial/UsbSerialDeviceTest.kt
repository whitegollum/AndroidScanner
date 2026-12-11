// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.device.usbserial

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UsbSerialDeviceTest {
    @Test
    fun `vid pid en hexadecimal de cuatro cifras`() {
        assertEquals("303A:1001", UsbSerialDevice("/dev/bus/usb/001/002", 0x303A, 0x1001).vidPid)
        assertEquals("0403:6001", formatVidPid(0x0403, 0x6001))
    }

    @Test
    fun `reconoce la placa Bruce objetivo`() {
        assertTrue(UsbSerialDevice("a", 0x303A, 0x1001).isEspressifNative)
        assertFalse(UsbSerialDevice("a", 0x10C4, 0xEA60).isEspressifNative)
    }

    @Test
    fun `configuracion por defecto 115200 con DTR y sin RTS`() {
        val c = SerialConfig()
        assertEquals(115_200, c.baudRate)
        assertTrue(c.dtr)
        assertFalse(c.rts)
    }
}
