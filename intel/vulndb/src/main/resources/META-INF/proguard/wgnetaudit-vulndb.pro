# SPDX-License-Identifier: GPL-3.0-or-later
# Reglas R8 empaquetadas en el JAR: la caché de vulnerabilidades se serializa con kotlinx.serialization.
-keep class com.wgnetaudit.intel.vulndb.Stored* { *; }
-keep class com.wgnetaudit.intel.vulndb.*$$serializer { *; }
-keepclassmembers class com.wgnetaudit.intel.vulndb.** { *** Companion; kotlinx.serialization.KSerializer serializer(...); }
