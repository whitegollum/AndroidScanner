// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.device.usbserial.di

import com.wgnetaudit.device.usbserial.AndroidUsbSerialPorts
import com.wgnetaudit.device.usbserial.UsbSerialPorts
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@Module
@InstallIn(SingletonComponent::class)
internal abstract class UsbSerialModule {
    @Binds
    abstract fun bindUsbSerialPorts(impl: AndroidUsbSerialPorts): UsbSerialPorts
}
