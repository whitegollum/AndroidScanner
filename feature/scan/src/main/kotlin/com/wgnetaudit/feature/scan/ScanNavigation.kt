// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan

import androidx.navigation.NavGraphBuilder
import androidx.navigation.compose.composable
import com.wgnetaudit.feature.scan.findings.FindingDetailScreenRoute
import com.wgnetaudit.feature.scan.findings.FindingsScreenRoute
import com.wgnetaudit.feature.scan.history.CompareScreenRoute
import com.wgnetaudit.feature.scan.history.HistoryScreenRoute
import com.wgnetaudit.feature.scan.history.InventoryScreenRoute
import com.wgnetaudit.feature.scan.history.SessionFindingScreenRoute
import com.wgnetaudit.feature.scan.history.SessionHostScreenRoute
import com.wgnetaudit.feature.scan.history.SessionScreenRoute
import com.wgnetaudit.interact.Interaction
import kotlinx.serialization.Serializable

@Serializable
data object ScanRoute

@Serializable
data class HostDetailRoute(val ip: String)

@Serializable
data object FindingsRoute

@Serializable
data class FindingDetailRoute(val key: String)

@Serializable
data class HistoryRoute(val networkKey: String)

@Serializable
data class SessionRoute(val id: Long)

@Serializable
data class SessionHostRoute(val id: Long, val ip: String)

@Serializable
data class SessionFindingRoute(val id: Long, val key: String)

@Serializable
data class CompareRoute(val beforeId: Long, val afterId: Long)

@Serializable
data class InventoryRoute(val networkKey: String)

/** Navegación entre las pantallas de resultados, historial e inventario. */
interface ScanNavigator {
    fun back()
    fun host(ip: String)
    fun findings()
    fun finding(key: String)
    fun history(networkKey: String)
    fun session(id: Long)
    fun sessionHost(id: Long, ip: String)
    fun sessionFinding(id: Long, key: String)
    fun compare(beforeId: Long, afterId: Long)
    fun inventory(networkKey: String)

    /** Abre el cliente de un servicio: la web fuera de la app, el resto en su pantalla (FR-INT). */
    fun interact(interaction: Interaction)
}

fun NavGraphBuilder.scanScreens(nav: ScanNavigator) {
    scanScreens(nav, onBack = nav::back, onOpenHost = nav::host, onOpenFindings = nav::findings, onOpenFinding = nav::finding, onOpenHistory = nav::history)
    composable<HistoryRoute> { HistoryScreenRoute(onBack = nav::back, onOpenSession = nav::session, onOpenInventory = nav::inventory) }
    composable<SessionRoute> {
        SessionScreenRoute(onBack = nav::back, onOpenFinding = nav::sessionFinding, onOpenHost = nav::sessionHost, onCompare = nav::compare)
    }
    composable<SessionHostRoute> { SessionHostScreenRoute(onBack = nav::back, onOpenFinding = nav::sessionFinding, onInteract = nav::interact) }
    composable<SessionFindingRoute> { SessionFindingScreenRoute(onBack = nav::back) }
    composable<CompareRoute> { CompareScreenRoute(onBack = nav::back) }
    composable<InventoryRoute> { InventoryScreenRoute(onBack = nav::back) }
}

private fun NavGraphBuilder.scanScreens(
    nav: ScanNavigator,
    onBack: () -> Unit,
    onOpenHost: (String) -> Unit,
    onOpenFindings: () -> Unit,
    onOpenFinding: (String) -> Unit,
    onOpenHistory: (String) -> Unit,
) {
    composable<ScanRoute> {
        ScanScreenRoute(onBack = onBack, onOpenHost = onOpenHost, onOpenFindings = onOpenFindings, onOpenHistory = onOpenHistory)
    }
    composable<HostDetailRoute> {
        HostDetailScreenRoute(onBack = onBack, onOpenFinding = onOpenFinding, onInteract = nav::interact)
    }
    composable<FindingsRoute> {
        FindingsScreenRoute(onBack = onBack, onOpenFinding = onOpenFinding)
    }
    composable<FindingDetailRoute> {
        FindingDetailScreenRoute(onBack = onBack)
    }
}
