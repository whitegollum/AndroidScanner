# SPDX-License-Identifier: GPL-3.0-or-later
# Reglas R8 empaquetadas en el JAR: el modelo del fichero de firmas se deserializa con kotlinx.serialization.
-keep class com.wgnetaudit.scan.fingerprint.SignatureFile { *; }
-keep class com.wgnetaudit.scan.fingerprint.ProbeDef { *; }
-keep class com.wgnetaudit.scan.fingerprint.MatchDef { *; }
-keep class com.wgnetaudit.scan.fingerprint.*$$serializer { *; }
-keepclassmembers class com.wgnetaudit.scan.fingerprint.** { *** Companion; kotlinx.serialization.KSerializer serializer(...); }
