// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.data.di

import android.content.Context
import androidx.room.Room
import com.wgnetaudit.core.data.crypto.DatabaseKeyProvider
import com.wgnetaudit.core.data.db.NetworkDao
import com.wgnetaudit.core.data.db.WgDatabase
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object DatabaseModule {

    @Provides
    @Singleton
    fun provideDatabase(
        @ApplicationContext context: Context,
        keyProvider: DatabaseKeyProvider,
    ): WgDatabase {
        System.loadLibrary("sqlcipher")
        val factory = SupportOpenHelperFactory(keyProvider.getOrCreatePassphrase())
        return Room.databaseBuilder(context, WgDatabase::class.java, WgDatabase.FILE_NAME)
            .openHelperFactory(factory)
            .addMigrations(WgDatabase.MIGRATION_1_2)
            .build()
    }

    @Provides
    fun provideNetworkDao(db: WgDatabase): NetworkDao = db.networkDao()
}
