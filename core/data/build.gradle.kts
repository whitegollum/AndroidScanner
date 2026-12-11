// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.android.library)
    alias(libs.plugins.wg.hilt)
    alias(libs.plugins.room)
}

android {
    defaultConfig {
        consumerProguardFiles("consumer-rules.pro")
    }
}

room {
    schemaDirectory("$projectDir/schemas")
}

dependencies {
    api(project(":core:model"))
    implementation(project(":intel:vulndb"))
    // Ajustes de la consola Bruce (SPEC-002 MB-2).
    implementation(project(":interact:bruce"))
    implementation(libs.room.runtime)
    implementation(libs.room.ktx)
    ksp(libs.room.compiler)
    implementation(libs.sqlcipher.android)
    implementation(libs.androidx.sqlite)
    implementation(libs.kotlinx.coroutines.core)

    androidTestImplementation(libs.kotlinx.coroutines.test)
    androidTestImplementation(libs.room.testing)
}
