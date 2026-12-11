// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.jvm.library)
}

dependencies {
    api(project(":scan:discovery"))

    testImplementation(libs.kotlinx.coroutines.test)
}
