// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data.di

import com.wgnetaudit.core.data.RoomNetworkAuthorizations
import com.wgnetaudit.core.data.RoomAcceptedRisks
import com.wgnetaudit.core.data.RoomDeviceInventory
import com.wgnetaudit.core.data.RoomScanHistory
import com.wgnetaudit.core.data.RoomUserSettings
import com.wgnetaudit.core.data.RoomBruceSettings
import com.wgnetaudit.interact.bruce.BruceSettingsStore
import com.wgnetaudit.core.model.settings.UserSettings
import com.wgnetaudit.core.model.history.DeviceInventory
import com.wgnetaudit.core.model.history.ScanHistory
import com.wgnetaudit.core.data.RoomSecretSettings
import com.wgnetaudit.core.model.audit.AcceptedRisks
import com.wgnetaudit.core.data.RoomVulnCache
import com.wgnetaudit.core.model.settings.SecretSettings
import com.wgnetaudit.intel.vulndb.VulnCache
import com.wgnetaudit.core.model.network.NetworkAuthorizations
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@Module
@InstallIn(SingletonComponent::class)
internal abstract class DataBindingsModule {
    @Binds
    abstract fun bindNetworkAuthorizations(impl: RoomNetworkAuthorizations): NetworkAuthorizations

    @Binds
    abstract fun bindVulnCache(impl: RoomVulnCache): VulnCache

    @Binds
    abstract fun bindSecretSettings(impl: RoomSecretSettings): SecretSettings

    @Binds
    abstract fun bindAcceptedRisks(impl: RoomAcceptedRisks): AcceptedRisks

    @Binds
    abstract fun bindScanHistory(impl: RoomScanHistory): ScanHistory

    @Binds
    abstract fun bindDeviceInventory(impl: RoomDeviceInventory): DeviceInventory

    @Binds
    abstract fun bindUserSettings(impl: RoomUserSettings): UserSettings

    @Binds
    abstract fun bindBruceSettings(impl: RoomBruceSettings): BruceSettingsStore
}
