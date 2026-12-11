// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.net.platform.di

import com.wgnetaudit.net.platform.AndroidNetworkInfoSource
import com.wgnetaudit.net.platform.NetworkInfoSource
import com.wgnetaudit.net.platform.WifiMulticastLock
import com.wgnetaudit.scan.discovery.MulticastLock
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@Module
@InstallIn(SingletonComponent::class)
internal abstract class NetPlatformModule {
    @Binds
    abstract fun bindNetworkInfoSource(impl: AndroidNetworkInfoSource): NetworkInfoSource

    @Binds
    abstract fun bindMulticastLock(impl: WifiMulticastLock): MulticastLock
}
