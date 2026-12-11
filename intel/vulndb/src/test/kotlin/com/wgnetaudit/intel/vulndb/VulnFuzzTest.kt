// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.vulndb

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.Test
import kotlin.random.Random

/**
 * Fuzzing de los analizadores de NVD, KEV y EPSS (NFR-07): JSON con estructura válida pero tipos o
 * campos inesperados no deben romper la app. JSON inválido solo lanza [SerializationException],
 * que el servicio convierte en "no disponible".
 */
class VulnFuzzTest {
    private val random = Random(42_42)
    private val values = listOf("null", "1", "-3.5", "true", "\"x\"", "[]", "{}", "[1,\"a\",null]", "{\"a\":{}}", "\"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*\"")
    private val keys = listOf("id", "descriptions", "lang", "value", "metrics", "cvssMetricV31", "cvssData", "baseScore", "baseSeverity",
        "configurations", "nodes", "operator", "cpeMatch", "vulnerable", "criteria", "versionEndExcluding", "weaknesses", "description",
        "references", "url", "published", "vulnerabilities", "cveID", "dateAdded", "knownRansomwareCampaignUse", "data", "cve", "epss", "percentile",
        "products", "cpe", "cpeName", "totalResults", "type")

    /** Objeto JSON aleatorio de profundidad limitada con las claves que miran los analizadores. */
    private fun randomJson(depth: Int = 0): String = when {
        depth > 4 || random.nextInt(4) == 0 -> values.random(random)
        random.nextBoolean() -> "[" + List(random.nextInt(0, 4)) { randomJson(depth + 1) }.joinToString(",") + "]"
        else -> "{" + List(random.nextInt(0, 6)) { "\"${keys.random(random)}\":${randomJson(depth + 1)}" }.joinToString(",") + "}"
    }

    @Test
    fun `cve de nvd con estructura aleatoria`() {
        val product = Cpe.parse("cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*")!!
        repeat(20_000) {
            val element = lenientJson.parseToJsonElement(randomJson())
            (element as? JsonObject)?.let { NvdClient.parseCve(it, product) }
        }
    }

    @Test
    fun `kev y epss con estructura aleatoria o json roto`() {
        repeat(10_000) {
            val text = if (random.nextInt(5) == 0) randomJson().dropLast(random.nextInt(0, 3)) else randomJson()
            try {
                KevClient.parse(text)
                EpssClient.parse(text)
            } catch (_: SerializationException) {
                // JSON inválido: previsto
            }
        }
    }

    @Test
    fun `cpe y versiones arbitrarias`() {
        repeat(20_000) {
            val s = String(CharArray(random.nextInt(0, 60)) { ":*.-_\\abc019xyz".random(random) })
            Cpe.parse(s)
            VersionComparator.compare(s, s.reversed())
        }
        lenientJson.parseToJsonElement("{}").jsonObject
    }
}
