// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.android.feature)
}

dependencies {
    implementation(project(":net:platform"))
    implementation(project(":scan:engine"))
    implementation(project(":intel:rules"))
}
