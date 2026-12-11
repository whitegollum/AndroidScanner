# SPDX-License-Identifier: GPL-3.0-or-later
# Reglas R8 de la app. Las de cada librería vienen en sus consumer-rules.pro.

# Rutas de navegación serializables (kotlinx.serialization).
-keepattributes *Annotation*, InnerClasses
-keepclassmembers @kotlinx.serialization.Serializable class com.wgnetaudit.** {
    *** Companion;
    kotlinx.serialization.KSerializer serializer(...);
}

# JSch (SSH, D-51) instancia sus algoritmos por nombre de clase desde su configuración.
-keep class com.jcraft.jsch.** { *; }
-dontwarn com.jcraft.jsch.**
-dontwarn org.bouncycastle.**
-dontwarn org.newsclub.**
-dontwarn com.sun.jna.**
-dontwarn org.ietf.jgss.**
-dontwarn org.slf4j.**
-dontwarn org.apache.logging.log4j.**

# SMB (FR-INT-23, D-56): smbj busca autenticadores y manejadores de eventos (mbassador) por reflexión.
-keep class com.hierynomus.** { *; }
-keep class net.engio.mbassy.** { *; }
-dontwarn org.ietf.jgss.**
-dontwarn javax.el.**
-dontwarn org.slf4j.**
-dontwarn org.bouncycastle.**
