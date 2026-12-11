// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.bruce

import androidx.navigation.NavGraphBuilder
import androidx.navigation.compose.composable
import kotlinx.serialization.Serializable

/** Consola serie de un dispositivo Bruce por USB (SPEC-002). */
@Serializable
data object BruceRoute

fun NavGraphBuilder.bruceScreen(onBack: () -> Unit) {
    composable<BruceRoute> { BruceScreenRoute(onBack) }
}
