// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

import com.wgnetaudit.buildlogic.lib
import com.wgnetaudit.buildlogic.libs
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.dependencies

/** Módulo de pantalla: librería Android + Compose + Hilt + rutas de navegación serializables. */
class AndroidFeatureConventionPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        with(target) {
            pluginManager.apply("wgnetaudit.android.library")
            pluginManager.apply("wgnetaudit.android.compose")
            pluginManager.apply("wgnetaudit.hilt")
            pluginManager.apply("org.jetbrains.kotlin.plugin.serialization")

            dependencies {
                add("implementation", project(":core:ui"))
                add("implementation", project(":core:model"))
                add("implementation", libs.lib("androidx-lifecycle-runtime-compose"))
                add("implementation", libs.lib("androidx-lifecycle-viewmodel-compose"))
                add("implementation", libs.lib("androidx-navigation-compose"))
                add("implementation", libs.lib("androidx-hilt-lifecycle-viewmodel-compose"))
                add("implementation", libs.lib("kotlinx-serialization-json"))
                add("testImplementation", libs.lib("turbine"))
                // Tests de pantallas en la JVM (Robolectric), incluida la comprobación de accesibilidad.
                add("testImplementation", libs.lib("robolectric"))
                add("testImplementation", platform(libs.lib("compose-bom")))
                add("testImplementation", libs.lib("compose-ui-test-junit4"))
                add("debugImplementation", libs.lib("compose-ui-test-manifest"))
            }
            extensions.configure<com.android.build.api.dsl.LibraryExtension> {
                testOptions.unitTests.isIncludeAndroidResources = true
            }
        }
    }
}
