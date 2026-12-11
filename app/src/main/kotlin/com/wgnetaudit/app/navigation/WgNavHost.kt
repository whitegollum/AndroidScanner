// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.app.navigation

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.platform.LocalContext
import com.wgnetaudit.feature.interact.interactScreens
import com.wgnetaudit.feature.interact.openExternal
import com.wgnetaudit.feature.interact.route
import com.wgnetaudit.interact.Interaction
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.wgnetaudit.app.about.AboutScreen
import com.wgnetaudit.feature.bruce.BruceRoute
import com.wgnetaudit.feature.bruce.bruceScreen
import com.wgnetaudit.feature.home.HomeRoute
import com.wgnetaudit.feature.home.SegmentPickerRoute
import com.wgnetaudit.feature.home.WifiNetworksRoute
import com.wgnetaudit.feature.home.homeScreen
import com.wgnetaudit.feature.scan.CompareRoute
import com.wgnetaudit.feature.settings.SettingsRoute
import com.wgnetaudit.feature.settings.settingsScreen
import com.wgnetaudit.feature.scan.FindingDetailRoute
import com.wgnetaudit.feature.scan.HistoryRoute
import com.wgnetaudit.feature.scan.InventoryRoute
import com.wgnetaudit.feature.scan.ScanNavigator
import com.wgnetaudit.feature.scan.SessionFindingRoute
import com.wgnetaudit.feature.scan.SessionHostRoute
import com.wgnetaudit.feature.scan.SessionRoute
import com.wgnetaudit.feature.scan.FindingsRoute
import com.wgnetaudit.feature.scan.HostDetailRoute
import com.wgnetaudit.feature.scan.ScanRoute
import com.wgnetaudit.feature.scan.scanScreens
import kotlinx.serialization.Serializable

@Serializable
data object AboutRoute

@Composable
fun WgNavHost(usbAttached: Int = 0) {
    val navController = rememberNavController()
    val context = LocalContext.current
    // Abierta por Android al enchufar una placa Bruce: directamente a su consola (SPEC-002 MB-2).
    LaunchedEffect(usbAttached) {
        if (usbAttached > 0) navController.navigate(BruceRoute) { launchSingleTop = true }
    }
    NavHost(navController = navController, startDestination = HomeRoute) {
        homeScreen(
            onOpenAbout = { navController.navigate(AboutRoute) },
            onOpenScan = { navController.navigate(ScanRoute) { launchSingleTop = true } },
            onOpenHistory = { key -> navController.navigate(HistoryRoute(key)) },
            onOpenSettings = { navController.navigate(SettingsRoute) },
            onOpenSegments = { navController.navigate(SegmentPickerRoute) },
            onBack = { navController.popBackStack() },
            onOpenWifiNetworks = { navController.navigate(WifiNetworksRoute) },
            onOpenBruce = { navController.navigate(BruceRoute) { launchSingleTop = true } },
        )
        bruceScreen(onBack = { navController.popBackStack() })
        settingsScreen(onBack = { navController.popBackStack() })
        interactScreens(onBack = { navController.popBackStack() }, onNavigate = { navController.navigate(it) })
        scanScreens(
            object : ScanNavigator {
                override fun back() { navController.popBackStack() }
                override fun host(ip: String) = navController.navigate(HostDetailRoute(ip))
                override fun findings() = navController.navigate(FindingsRoute)
                override fun finding(key: String) = navController.navigate(FindingDetailRoute(key))
                override fun history(networkKey: String) = navController.navigate(HistoryRoute(networkKey))
                override fun session(id: Long) = navController.navigate(SessionRoute(id))
                override fun sessionHost(id: Long, ip: String) = navController.navigate(SessionHostRoute(id, ip))
                override fun sessionFinding(id: Long, key: String) = navController.navigate(SessionFindingRoute(id, key))
                override fun compare(beforeId: Long, afterId: Long) = navController.navigate(CompareRoute(beforeId, afterId))
                override fun inventory(networkKey: String) = navController.navigate(InventoryRoute(networkKey))
                override fun interact(interaction: Interaction) {
                    val route = interaction.route()
                    if (route == null) openExternal(context, interaction.webUrl) else navController.navigate(route)
                }
            },
        )
        composable<AboutRoute> {
            AboutScreen(onBack = { navController.popBackStack() })
        }
    }
}
