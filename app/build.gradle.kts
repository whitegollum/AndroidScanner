// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

import java.util.Properties

plugins {
    alias(libs.plugins.wg.android.application)
    alias(libs.plugins.wg.android.compose)
    alias(libs.plugins.wg.hilt)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.licensee)
}

/**
 * Firma de release (NFR-13). La clave nunca está en el repositorio:
 * - CI: variables de entorno WG_KEYSTORE_FILE, WG_KEYSTORE_PASSWORD, WG_KEY_ALIAS, WG_KEY_PASSWORD.
 * - Local: fichero keystore.properties (ignorado por git) con storeFile, storePassword, keyAlias, keyPassword.
 * Sin ninguna de las dos, el APK release se genera sin firmar.
 */
val releaseSigning: Map<String, String>? = run {
    val env = System.getenv()
    if (env["WG_KEYSTORE_FILE"] != null) {
        mapOf(
            "storeFile" to env.getValue("WG_KEYSTORE_FILE"),
            "storePassword" to env.getValue("WG_KEYSTORE_PASSWORD"),
            "keyAlias" to env.getValue("WG_KEY_ALIAS"),
            "keyPassword" to env.getValue("WG_KEY_PASSWORD"),
        )
    } else {
        val file = rootProject.file("keystore.properties")
        if (file.exists()) {
            val props = Properties().apply { file.inputStream().use(::load) }
            props.stringPropertyNames().associateWith { props.getProperty(it) }
        } else {
            null
        }
    }
}

android {
    namespace = "com.wgnetaudit.app"

    defaultConfig {
        applicationId = "com.wgnetaudit.app"
        versionCode = 200
        versionName = "1.10.0"
    }

    signingConfigs {
        if (releaseSigning != null) {
            create("release") {
                storeFile = rootProject.file(releaseSigning.getValue("storeFile"))
                storePassword = releaseSigning.getValue("storePassword")
                keyAlias = releaseSigning.getValue("keyAlias")
                keyPassword = releaseSigning.getValue("keyPassword")
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (releaseSigning != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
}

/** NFR-14: solo licencias compatibles con GPL-3.0-or-later. Una dependencia nueva con otra licencia rompe el build. */
licensee {
    // Ampliar solo con licencias compatibles con GPL-3.0 (p. ej. MIT, BSD-2/3-Clause, LGPL) y anotarlo en el PR.
    allow("Apache-2.0")
    // SMB (D-56): mbassador y slf4j son MIT; BouncyCastle usa su licencia, equivalente a MIT.
    allow("MIT")
    allowUrl("https://opensource.org/license/mit") { because("SLF4J, licencia MIT") }
    allowUrl("https://www.bouncycastle.org/licence.html") { because("Bouncy Castle Licence, equivalente a MIT") }
    allowUrl("https://www.zetetic.net/sqlcipher/license/") { because("SQLCipher Community Edition, licencia BSD-3-Clause") }
    // JSch (SSH, D-51) y el código que incluye: JZlib (BSD-3-Clause) y jBCrypt (ISC). Compatibles con GPL-3.0.
    allowUrl("https://github.com/mwiede/jsch/blob/master/LICENSE.txt") { because("JSch, licencia BSD-3-Clause") }
    allowUrl("https://github.com/mwiede/jsch/blob/master/LICENSE.JZlib.txt") { because("JZlib incluido en JSch, licencia BSD-3-Clause") }
    allowUrl("https://github.com/mwiede/jsch/blob/master/LICENSE.jBCrypt.txt") { because("jBCrypt incluido en JSch, licencia ISC") }
    // SPEC-002 D-B02: el POM que genera JitPack no declara licencia; el proyecto es MIT (LICENSE.txt del repo).
    allowDependency("com.github.mik3y", "usb-serial-for-android", libs.versions.usbSerial.get()) {
        because("usb-serial-for-android, licencia MIT")
    }
}

dependencies {
    implementation(project(":core:ui"))
    implementation(project(":core:data"))
    implementation(project(":net:platform"))
    implementation(project(":feature:home"))
    implementation(project(":feature:scan"))
    implementation(project(":feature:settings"))
    implementation(project(":feature:interact"))
    implementation(project(":feature:bruce"))
    implementation(project(":scan:engine"))
    implementation(project(":intel:vulndb"))
    implementation(project(":intel:rules"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.junit4)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.compose.ui.test.junit4)
    debugImplementation(libs.compose.ui.test.manifest)
}
