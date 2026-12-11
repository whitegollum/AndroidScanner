// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.app.di

import com.wgnetaudit.core.model.settings.SecretSettings
import com.wgnetaudit.intel.vulndb.EpssClient
import com.wgnetaudit.intel.vulndb.KevClient
import com.wgnetaudit.intel.vulndb.NvdClient
import com.wgnetaudit.intel.vulndb.UrlConnectionFetcher
import com.wgnetaudit.intel.vulndb.VulnCache
import com.wgnetaudit.intel.vulndb.VulnerabilityService
import com.wgnetaudit.intel.vulndb.WindowRateLimiter
import com.wgnetaudit.net.platform.icmp.DatagramIcmpSweeper
import com.wgnetaudit.scan.discovery.ExecPingSweeper
import com.wgnetaudit.scan.discovery.MulticastLock
import com.wgnetaudit.scan.discovery.ReachableSweeper
import com.wgnetaudit.scan.engine.DiscoveryOrchestrator
import com.wgnetaudit.scan.engine.DiscoverySources
import com.wgnetaudit.scan.engine.NetworkDiscoverySources
import com.wgnetaudit.scan.engine.ScanController
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import javax.inject.Qualifier
import javax.inject.Singleton

@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class ApplicationScope

/** Une el motor de escaneo (Kotlin puro) con las implementaciones de Android. */
@Module
@InstallIn(SingletonComponent::class)
object ScanModule {

    @Provides
    @Singleton
    @ApplicationScope
    fun provideApplicationScope(): CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** ICMP por orden de preferencia (SPEC-001 §6.2): ping socket → /system/bin/ping → isReachable. */
    @Provides
    @Singleton
    fun provideDiscoverySources(
        datagram: DatagramIcmpSweeper,
        multicastLock: MulticastLock,
        vulnerabilityService: VulnerabilityService,
    ): DiscoverySources =
        NetworkDiscoverySources(
            icmpSweepers = listOf(datagram, ExecPingSweeper(), ReachableSweeper()),
            multicastLock = multicastLock,
            vulnerabilityService = vulnerabilityService,
        )

    /**
     * NVD, CISA KEV y FIRST EPSS (SPEC-001 §4.6). Límite de NVD: 5 peticiones/30 s sin clave y 50 con la
     * clave personal del usuario (FR-VULN-04). Los limitadores son únicos para toda la app.
     */
    @Provides
    @Singleton
    fun provideVulnerabilityService(cache: VulnCache, secrets: SecretSettings): VulnerabilityService {
        val fetcher = UrlConnectionFetcher()
        val anonymous = WindowRateLimiter(maxRequests = 5, windowMillis = 30_000)
        val withKey = WindowRateLimiter(maxRequests = 50, windowMillis = 30_000)
        return VulnerabilityService(
            nvd = NvdClient(fetcher, apiKey = { secrets.nvdApiKey() }, limiterFor = { hasKey -> if (hasKey) withKey else anonymous }),
            kev = KevClient(fetcher),
            epss = EpssClient(fetcher),
            cache = cache,
        )
    }

    @Provides
    @Singleton
    fun provideScanController(sources: DiscoverySources, @ApplicationScope scope: CoroutineScope): ScanController =
        ScanController(DiscoveryOrchestrator(sources), scope)
}
