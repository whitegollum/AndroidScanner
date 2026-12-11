// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.android.feature)
}

dependencies {
    implementation(project(":scan:engine"))
    implementation(project(":intel:rules"))
    api(project(":interact:clients"))
    // Subred Wi-Fi actual para Wake-on-LAN (FR-INT-22).
    implementation(project(":net:platform"))
}
