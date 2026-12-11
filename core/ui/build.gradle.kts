// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.android.library)
    alias(libs.plugins.wg.android.compose)
}

dependencies {
    api(libs.compose.material3)
    api(libs.compose.material.icons)
}
