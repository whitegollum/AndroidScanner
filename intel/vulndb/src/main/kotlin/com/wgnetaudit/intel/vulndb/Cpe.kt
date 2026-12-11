// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.vulndb

/** CPE 2.3 formateado (`cpe:2.3:part:vendor:product:version:update:...`), solo los campos usados. */
data class Cpe(val part: String, val vendor: String, val product: String, val version: String, val update: String) {

    /** Versión concreta, o nula si es comodín (`*`) o no aplica (`-`). */
    val concreteVersion: String? get() = version.takeUnless { it == "*" || it == "-" || it.isBlank() }

    val productKey: String get() = "$vendor:$product"

    /** Cadena de consulta a NVD sin versión: devuelve todos los CVE del producto (FR-VULN-01). */
    fun productMatchString(): String = "cpe:2.3:$part:$vendor:$product:*:*:*:*:*:*:*:*"

    override fun toString(): String = "cpe:2.3:$part:$vendor:$product:$version:$update:*:*:*:*:*:*"

    companion object {
        fun parse(text: String): Cpe? {
            val fields = splitUnescaped(text)
            if (fields.size < 7 || fields[0] != "cpe" || fields[1] != "2.3") return null
            val (part, vendor, product) = Triple(fields[2], fields[3], fields[4])
            if (part !in setOf("a", "o", "h") || vendor.isBlank() || product.isBlank() || vendor == "*" || product == "*") return null
            return Cpe(part, unescape(vendor), unescape(product), unescape(fields[5]), unescape(fields[6]))
        }

        /** Los CPE escapan `:` como `\:`; se respeta al partir. */
        private fun splitUnescaped(text: String): List<String> {
            val out = mutableListOf<String>()
            val current = StringBuilder()
            var escaped = false
            for (c in text) {
                when {
                    escaped -> { current.append('\\').append(c); escaped = false }
                    c == '\\' -> escaped = true
                    c == ':' -> { out += current.toString(); current.clear() }
                    else -> current.append(c)
                }
            }
            out += current.toString()
            return out
        }

        private fun unescape(s: String) = s.replace("\\:", ":").replace("\\.", ".").replace("\\-", "-").replace("\\_", "_").lowercase()
    }
}

/**
 * Comparación de versiones de software tolerante a formatos variados (`1.4.59`, `8.9p1`, `2020.81`,
 * `1.0rc1`): se compara por segmentos numéricos y alfabéticos.
 */
object VersionComparator : Comparator<String> {
    private val TOKEN = Regex("[0-9]+|[a-z]+")

    override fun compare(a: String, b: String): Int {
        val ta = TOKEN.findAll(a.lowercase()).map { it.value }.toList()
        val tb = TOKEN.findAll(b.lowercase()).map { it.value }.toList()
        for (i in 0 until maxOf(ta.size, tb.size)) {
            val x = ta.getOrNull(i)
            val y = tb.getOrNull(i)
            when {
                // "1.0" > "1.0rc1" (prerelease), pero "8.9" < "8.9p1" y "1.0" < "1.0.1" (posteriores).
                x == null -> return if (y!!.isPrerelease()) 1 else -1
                y == null -> return if (x.isPrerelease()) -1 else 1
                x.isNumeric() && y.isNumeric() -> {
                    val c = x.trimStart('0').padStart(1, '0').let { xs ->
                        val ys = y.trimStart('0').padStart(1, '0')
                        if (xs.length != ys.length) xs.length.compareTo(ys.length) else xs.compareTo(ys)
                    }
                    if (c != 0) return c
                }
                x.isNumeric() -> return 1 // número > etiqueta de prerelease
                y.isNumeric() -> return -1
                else -> x.compareTo(y).let { if (it != 0) return it }
            }
        }
        return 0
    }

    fun equal(a: String, b: String) = compare(a, b) == 0

    private fun String.isNumeric() = isNotEmpty() && all(Char::isDigit)
    private fun String.isPrerelease() = this in PRERELEASE

    private val PRERELEASE = setOf("a", "b", "alpha", "beta", "rc", "pre", "preview", "dev", "snapshot", "m")
}
