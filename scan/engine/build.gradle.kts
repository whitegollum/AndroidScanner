// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.jvm.library)
    alias(libs.plugins.kotlin.serialization)
}

dependencies {
    api(project(":scan:discovery"))
    api(project(":scan:ports"))
    api(project(":scan:fingerprint"))
    api(project(":intel:vulndb"))
    // Clientes de solo lectura para las comprobaciones automáticas (FR-INT-16, D-49).
    implementation(project(":interact:clients"))

    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.turbine)
}
