// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

// SPEC-002 §5: protocolo de la CLI serie de Bruce. Kotlin puro, implementación propia (clean-room, D-B01).
plugins {
    alias(libs.plugins.wg.jvm.library)
    alias(libs.plugins.kotlin.serialization)
}

dependencies {
    implementation(libs.kotlinx.coroutines.core)
    // Los ajustes (MB-2) se guardan como JSON en la base de datos cifrada.
    api(libs.kotlinx.serialization.json)
    testImplementation(libs.kotlinx.coroutines.test)
}
