// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

pluginManagement {
    includeBuild("build-logic")
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // SPEC-002 D-B02: usb-serial-for-android (MIT) solo se publica en JitPack.
        maven("https://jitpack.io") {
            content { includeGroup("com.github.mik3y") }
        }
    }
}

rootProject.name = "WGnetAudit"

include(
    ":app",
    ":core:model",
    ":core:common",
    ":core:data",
    ":core:ui",
    ":net:platform",
    ":scan:discovery",
    ":scan:ports",
    ":scan:fingerprint",
    ":scan:engine",
    ":intel:vulndb",
    ":intel:rules",
    ":interact:clients",
    ":interact:bruce",
    ":feature:home",
    ":feature:scan",
    ":feature:settings",
    ":feature:interact",
    ":device:usbserial",
    ":feature:bruce",
)
