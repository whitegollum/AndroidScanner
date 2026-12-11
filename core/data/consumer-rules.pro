# SPDX-License-Identifier: GPL-3.0-or-later
# SQLCipher usa JNI: sus clases nativas no pueden ofuscarse ni eliminarse.
-keep class net.zetetic.database.** { *; }
-keep class net.zetetic.database.sqlcipher.** { *; }
