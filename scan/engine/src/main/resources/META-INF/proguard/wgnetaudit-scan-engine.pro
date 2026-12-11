# SPDX-License-Identifier: GPL-3.0-or-later
# Reglas R8 empaquetadas en el JAR: historial e informes se serializan con kotlinx.serialization (D-30).
-keepclassmembers @kotlinx.serialization.Serializable class com.wgnetaudit.scan.engine.** { *** Companion; kotlinx.serialization.KSerializer serializer(...); }
-keep class com.wgnetaudit.scan.engine.**$$serializer { *; }
-keepclassmembers class com.wgnetaudit.scan.engine.** { *** Companion; }
