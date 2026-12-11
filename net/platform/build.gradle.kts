// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.android.library)
    alias(libs.plugins.wg.hilt)
}

dependencies {
    api(project(":core:model"))
    api(project(":scan:discovery"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.core)
}
