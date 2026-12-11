// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.vulndb

import kotlinx.coroutines.delay
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import java.net.URLEncoder

class VulnSourceException(message: String, val httpCode: Int? = null) : Exception(message)

/** Criterio de configuración NVD relevante para un producto, ya filtrado (solo `vulnerable = true`). */
@Serializable
data class StoredCriterion(
    val version: String,
    val update: String = "*",
    val startIncluding: String? = null,
    val startExcluding: String? = null,
    val endIncluding: String? = null,
    val endExcluding: String? = null,
    /** El criterio está en un nodo AND (p. ej. "solo en tal sistema operativo"). */
    val combined: Boolean = false,
)

/** CVE reducido a lo que necesita la app: se guarda en la caché cifrada (FR-VULN-03). */
@Serializable
data class StoredCve(
    val id: String,
    val en: String? = null,
    val es: String? = null,
    val cvssVersion: String? = null,
    val score: Double? = null,
    val severity: String? = null,
    val vector: String? = null,
    val cwes: List<String> = emptyList(),
    val published: String? = null,
    val refs: List<String> = emptyList(),
    val criteria: List<StoredCriterion> = emptyList(),
)

@Serializable
data class StoredProduct(val cves: List<StoredCve>)

@Serializable
data class StoredKev(val dateAdded: String, val ransomware: Boolean)

@Serializable
data class StoredEpss(val score: Double, val percentile: Double)

internal val lenientJson = Json { ignoreUnknownKeys = true; isLenient = true }

/** Cliente de la API 2.0 de NVD (FR-VULN-01, FR-VULN-02, FR-VULN-04). */
class NvdClient(
    private val fetcher: HttpFetcher,
    private val apiKey: suspend () -> String?,
    private val limiterFor: (hasKey: Boolean) -> WindowRateLimiter,
    private val backoff: suspend (Long) -> Unit = { delay(it) },
) {
    /** Todos los CVE del producto (cualquier versión), paginando. Solo se envía el CPE del producto. */
    suspend fun productCves(cpe: Cpe): List<StoredCve> {
        val result = mutableListOf<StoredCve>()
        var start = 0
        while (true) {
            val url = "$BASE/cves/2.0?virtualMatchString=${enc(cpe.productMatchString())}&resultsPerPage=$PAGE&startIndex=$start"
            val root = lenientJson.parseToJsonElement(request(url)) as? JsonObject ?: throw VulnSourceException("Respuesta de NVD no válida")
            val vulns = root.arr("vulnerabilities")
            // Un CVE con datos inesperados se descarta y no tumba la consulta del producto (fuzzing).
            vulns.forEach { v -> v.obj("cve")?.let { c -> runCatching { parseCve(c, cpe) }.getOrNull()?.let(result::add) } }
            val total = root.int("totalResults") ?: 0
            start += vulns.size
            if (vulns.isEmpty() || start >= total || start >= MAX_CVES) break
        }
        return result
    }

    /**
     * Busca el CPE de un producto por nombre en el diccionario de NVD (FR-VULN-02).
     * Devuelve el `vendor:product` más frecuente cuyo nombre de producto contenga el término.
     */
    suspend fun resolveCpe(productName: String): Cpe? {
        val keyword = productName.lowercase().replace(Regex("[^a-z0-9 ]"), " ").trim().replace(Regex("\\s+"), " ")
        if (keyword.length < 3) return null
        val url = "$BASE/cpes/2.0?keywordSearch=${enc(keyword)}&resultsPerPage=100"
        val root = lenientJson.parseToJsonElement(request(url)) as? JsonObject ?: return null
        val token = keyword.substringBefore(' ').replace(" ", "")
        val candidates = root.arr("products")
            .mapNotNull { it.obj("cpe")?.str("cpeName")?.let(Cpe::parse) }
            .filter { it.part == "a" && token in it.product.replace("_", "").replace("-", "") }
        return candidates.groupingBy { it.productKey }.eachCount().maxByOrNull { it.value }?.key?.let { key ->
            val (vendor, product) = key.split(':', limit = 2)
            Cpe("a", vendor, product, "*", "*")
        }
    }

    private suspend fun request(url: String): String {
        val key = apiKey()?.takeIf { it.isNotBlank() }
        val headers = if (key != null) mapOf("apiKey" to key) else emptyMap()
        val limiter = limiterFor(key != null)
        var attempt = 0
        while (true) {
            limiter.acquire()
            val response = fetcher.get(url, headers)
            when {
                response.code == 200 -> return response.body
                response.code in RETRYABLE && attempt < MAX_RETRIES -> {
                    backoff((response.retryAfterSeconds?.times(1000)) ?: (BACKOFF_MS shl attempt))
                    attempt++
                }
                else -> throw VulnSourceException("NVD respondió ${response.code}", response.code)
            }
        }
    }

    internal companion object {
        const val BASE = "https://services.nvd.nist.gov/rest/json"
        private const val PAGE = 2000
        private const val MAX_CVES = 10_000
        private const val MAX_RETRIES = 3
        private const val BACKOFF_MS = 6_000L
        private val RETRYABLE = setOf(403, 429, 500, 502, 503, 504)
        private const val MAX_REFS = 5

        fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")

        /** Extrae del JSON de NVD solo lo necesario y los criterios del producto consultado. */
        fun parseCve(cve: JsonObject, product: Cpe): StoredCve? {
            val id = cve.str("id") ?: return null
            val descriptions = cve.arr("descriptions")
            val metrics = cve.obj("metrics")
            val cvss = listOf("cvssMetricV40" to "4.0", "cvssMetricV31" to "3.1", "cvssMetricV30" to "3.0", "cvssMetricV2" to "2.0")
                .firstNotNullOfOrNull { (key, version) -> pickMetric(metrics?.get(key).objects())?.let { version to it } }
            val criteria = cve.arr("configurations").flatMap { config ->
                val configAnd = config.str("operator") == "AND"
                config.arr("nodes").flatMap { n ->
                    val combined = configAnd || n.str("operator") == "AND"
                    n.arr("cpeMatch").mapNotNull { m -> criterion(m, product, combined) }
                }
            }
            return StoredCve(
                id = id,
                en = descriptions.firstOrNull { it.str("lang") == "en" }?.str("value"),
                es = descriptions.firstOrNull { it.str("lang") == "es" }?.str("value"),
                cvssVersion = cvss?.first,
                score = cvss?.second?.obj("cvssData")?.double("baseScore"),
                severity = cvss?.second?.let { it.obj("cvssData")?.str("baseSeverity") ?: it.str("baseSeverity") },
                vector = cvss?.second?.obj("cvssData")?.str("vectorString"),
                cwes = cve.arr("weaknesses").flatMap { w -> w.arr("description").mapNotNull { it.str("value") } }
                    .filter { it.startsWith("CWE-") }.distinct(),
                published = cve.str("published")?.take(10),
                refs = cve.arr("references").mapNotNull { it.str("url") }.take(MAX_REFS),
                criteria = criteria,
            )
        }

        private fun pickMetric(metrics: List<JsonObject>): JsonObject? =
            metrics.firstOrNull { it.str("type") == "Primary" } ?: metrics.firstOrNull()

        private fun criterion(m: JsonObject, product: Cpe, combined: Boolean): StoredCriterion? {
            if ((m["vulnerable"] as? JsonPrimitive)?.booleanOrNull != true) return null
            val cpe = m.str("criteria")?.let(Cpe::parse) ?: return null
            if (cpe.vendor != product.vendor || cpe.product != product.product) return null
            return StoredCriterion(
                version = cpe.version,
                update = cpe.update,
                startIncluding = m.str("versionStartIncluding"),
                startExcluding = m.str("versionStartExcluding"),
                endIncluding = m.str("versionEndIncluding"),
                endExcluding = m.str("versionEndExcluding"),
                combined = combined,
            )
        }
    }
}

/** Catálogo CISA KEV completo (≈1–2 MB), cacheado 24 h (FR-VULN-01, FR-VULN-03). */
class KevClient(private val fetcher: HttpFetcher) {
    suspend fun fetchAll(): Map<String, StoredKev> {
        val response = fetcher.get(URL, emptyMap())
        if (response.code != 200) throw VulnSourceException("CISA KEV respondió ${response.code}", response.code)
        return parse(response.body)
    }

    internal companion object {
        const val URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

        fun parse(body: String): Map<String, StoredKev> =
            (lenientJson.parseToJsonElement(body) as? JsonObject)?.arr("vulnerabilities").orEmpty().mapNotNull { o ->
                val id = o.str("cveID") ?: return@mapNotNull null
                id to StoredKev(o.str("dateAdded").orEmpty(), o.str("knownRansomwareCampaignUse").equals("Known", ignoreCase = true))
            }.toMap()
    }
}

/** Puntuaciones EPSS de FIRST, por lotes de CVE (solo se envían identificadores CVE). */
class EpssClient(private val fetcher: HttpFetcher) {
    suspend fun fetch(cveIds: Collection<String>): Map<String, StoredEpss> {
        val result = mutableMapOf<String, StoredEpss>()
        for (batch in cveIds.distinct().chunked(BATCH)) {
            val response = fetcher.get("$URL?cve=${batch.joinToString(",")}", emptyMap())
            if (response.code != 200) throw VulnSourceException("EPSS respondió ${response.code}", response.code)
            result += parse(response.body)
        }
        return result
    }

    internal companion object {
        const val URL = "https://api.first.org/data/v1/epss"
        private const val BATCH = 50

        fun parse(body: String): Map<String, StoredEpss> =
            (lenientJson.parseToJsonElement(body) as? JsonObject)?.arr("data").orEmpty().mapNotNull { o ->
                val id = o.str("cve") ?: return@mapNotNull null
                val score = o.str("epss")?.toDoubleOrNull() ?: return@mapNotNull null
                id to StoredEpss(score, o.str("percentile")?.toDoubleOrNull() ?: 0.0)
            }.toMap()
    }
}

internal fun JsonObject.arr(key: String): List<JsonObject> =
    (this[key] as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }

internal fun JsonObject.obj(key: String): JsonObject? = this[key] as? JsonObject

internal fun JsonElement?.objects(): List<JsonObject> = (this as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }

internal fun JsonObject.str(key: String): String? =
    (this[key] as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content

internal fun JsonObject.int(key: String): Int? = (this[key] as? JsonPrimitive)?.intOrNull

internal fun JsonObject.double(key: String): Double? = (this[key] as? JsonPrimitive)?.doubleOrNull
