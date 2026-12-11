// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.android.feature)
}

dependencies {
    // SPEC-002 §3: transporte USB serie y protocolo de la CLI de Bruce.
    api(project(":device:usbserial"))
    api(project(":interact:bruce"))
    // Reutiliza la decodificación UTF-8 por trozos, el filtro ANSI y el búfer del terminal de red.
    implementation(project(":interact:clients"))
    implementation(libs.kotlinx.coroutines.core)
}
