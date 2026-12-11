// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.buildlogic

import org.gradle.api.Project
import org.gradle.api.artifacts.MinimalExternalModuleDependency
import org.gradle.api.artifacts.VersionCatalog
import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.provider.Provider
import org.gradle.kotlin.dsl.getByType
import org.gradle.kotlin.dsl.withType
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinJvmCompile

/**
 * Valores de plataforma fijados en SPEC-001 (D-06, NFR-09).
 * compileSdk va por delante de targetSdk porque las librerías AndroidX actuales exigen compilar contra 37;
 * eso no cambia el comportamiento en ejecución, que lo fija targetSdk.
 */
object ProjectConfig {
    const val COMPILE_SDK = 37
    const val TARGET_SDK = 36
    const val MIN_SDK = 29
    const val NAMESPACE_ROOT = "com.wgnetaudit"
}

val Project.libs: VersionCatalog
    get() = extensions.getByType<VersionCatalogsExtension>().named("libs")

fun VersionCatalog.lib(alias: String): Provider<MinimalExternalModuleDependency> =
    findLibrary(alias).orElseThrow { IllegalArgumentException("Librería '$alias' no está en el catálogo") }

/** Todo el código Kotlin compila a bytecode Java 17. */
fun Project.configureKotlinJvm17() {
    tasks.withType<KotlinJvmCompile>().configureEach {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
            allWarningsAsErrors.set(false)
            freeCompilerArgs.add("-Xannotation-default-target=param-property")
        }
    }
}

/** Namespace derivado de la ruta del módulo: `:core:data` → `com.wgnetaudit.core.data`. */
fun Project.defaultNamespace(): String =
    ProjectConfig.NAMESPACE_ROOT + path.replace(':', '.').replace('-', '_')
