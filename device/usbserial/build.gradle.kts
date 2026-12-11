// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.android.library)
    alias(libs.plugins.wg.hilt)
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.core)
    // SPEC-002 D-B02: drivers USB serie (CDC-ACM y puentes UART), licencia MIT, publicado en JitPack.
    implementation(libs.usb.serial.android)
}
