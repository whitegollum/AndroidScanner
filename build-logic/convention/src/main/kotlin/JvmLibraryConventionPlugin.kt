// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

import com.wgnetaudit.buildlogic.configureKotlinJvm17
import com.wgnetaudit.buildlogic.lib
import com.wgnetaudit.buildlogic.libs
import org.gradle.api.JavaVersion
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.tasks.testing.Test
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.dependencies
import org.gradle.kotlin.dsl.withType

/** Módulo Kotlin puro (sin Android): dominio y utilidades testeables en la JVM con JUnit 5. */
class JvmLibraryConventionPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        with(target) {
            pluginManager.apply("org.jetbrains.kotlin.jvm")
            pluginManager.apply("com.android.lint")

            extensions.configure<JavaPluginExtension> {
                sourceCompatibility = JavaVersion.VERSION_17
                targetCompatibility = JavaVersion.VERSION_17
            }
            configureKotlinJvm17()

            dependencies {
                add("testImplementation", platform(libs.lib("junit5-bom")))
                add("testImplementation", libs.lib("junit5-jupiter"))
                add("testRuntimeOnly", libs.lib("junit5-launcher"))
            }
            tasks.withType<Test>().configureEach { useJUnitPlatform() }
        }
    }
}
