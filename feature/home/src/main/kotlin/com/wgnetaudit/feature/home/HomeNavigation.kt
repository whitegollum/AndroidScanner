// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import androidx.navigation.NavGraphBuilder
import androidx.navigation.compose.composable
import kotlinx.serialization.Serializable

@Serializable
data object HomeRoute

@Serializable
data object SegmentPickerRoute

fun NavGraphBuilder.homeScreen(
    onOpenAbout: () -> Unit,
    onOpenScan: () -> Unit,
    onOpenHistory: (String) -> Unit,
    onOpenSettings: () -> Unit,
    onOpenSegments: () -> Unit,
    onBack: () -> Unit,
    onOpenWifiNetworks: () -> Unit = {},
    onOpenBruce: () -> Unit = {},
) {
    composable<HomeRoute> {
        HomeScreenRoute(
            onOpenAbout = onOpenAbout,
            onOpenScan = onOpenScan,
            onOpenHistory = onOpenHistory,
            onOpenSettings = onOpenSettings,
            onOpenSegments = onOpenSegments,
            onOpenWifiNetworks = onOpenWifiNetworks,
            onOpenBruce = onOpenBruce,
        )
    }
    composable<SegmentPickerRoute> { SegmentPickerRoute(onBack) }
    composable<WifiNetworksRoute> { WifiNetworksRoute(onBack) }
}
