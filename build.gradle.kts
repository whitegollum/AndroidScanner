// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.ksp) apply false
    alias(libs.plugins.hilt) apply false
    alias(libs.plugins.room) apply false
    alias(libs.plugins.licensee) apply false
}

/**
 * D-03 / NFR-14: todo fichero fuente propio debe declarar la licencia del proyecto.
 * Se ejecuta en CI (`./gradlew checkSpdxHeaders`).
 */
tasks.register("checkSpdxHeaders") {
    group = "verification"
    description = "Comprueba la cabecera SPDX GPL-3.0-or-later en los ficheros fuente."
    val sources = fileTree(rootDir) {
        include("**/*.kt", "**/*.kts", "**/*.java")
        exclude("**/build/**", "**/.gradle/**", "**/.kotlin/**")
    }
    inputs.files(sources)
    val root = rootDir
    doLast {
        val header = "SPDX-License-Identifier: GPL-3.0-or-later"
        val missing = sources.files.filter { file ->
            file.useLines { lines -> lines.take(5).none { it.contains(header) } }
        }
        if (missing.isNotEmpty()) {
            throw GradleException(
                "Ficheros sin cabecera '$header':\n" +
                    missing.joinToString("\n") { "  " + it.relativeTo(root).path },
            )
        }
        logger.lifecycle("Cabeceras SPDX correctas en ${sources.files.size} ficheros.")
    }
}
