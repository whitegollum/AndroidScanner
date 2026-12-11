// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

plugins {
    alias(libs.plugins.wg.jvm.library)
}

dependencies {
    api(project(":core:model"))
    // Códecs DNS y NBSTAT compartidos con el descubrimiento (D-47).
    implementation(project(":scan:discovery"))
    // SSH (FR-INT-17, D-51): JSch, BSD-3-Clause, sin dependencias.
    implementation(libs.jsch)
    // SMB (FR-INT-23, D-56): smbj, Apache-2.0; arrastra BouncyCastle (MIT), mbassador (MIT), asn-one (Apache-2.0) y slf4j (MIT).
    implementation(libs.smbj)
}
