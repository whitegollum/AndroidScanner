// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.app.di

import com.wgnetaudit.app.scan.ScanRecorder
import com.wgnetaudit.core.model.history.NewDeviceTracker
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@Module
@InstallIn(SingletonComponent::class)
abstract class RecorderModule {
    @Binds
    abstract fun bindNewDeviceTracker(impl: ScanRecorder): NewDeviceTracker
}
