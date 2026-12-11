// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.intel.vulndb

import com.wgnetaudit.core.model.vuln.CvssSeverity
import com.wgnetaudit.core.model.vuln.MatchConfidence
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException

class VersionComparatorTest {
    private fun cmp(a: String, b: String) = VersionComparator.compare(a, b).coerceIn(-1, 1)

    @Test
    fun `orden de versiones`() {
        assertEquals(-1, cmp("1.4.59", "1.4.60"))
        assertEquals(1, cmp("1.10", "1.9"))
        assertEquals(0, cmp("8.9", "8.9.0".removeSuffix(".0")))
        assertEquals(-1, cmp("8.9", "8.9p1"))
        assertEquals(-1, cmp("1.0rc1", "1.0"))
        assertEquals(1, cmp("1.0.1", "1.0"))
        assertEquals(1, cmp("2020.81", "2019.78"))
        assertEquals(0, cmp("01.2", "1.2"))
    }
}

class CpeTest {
    @Test
    fun `parsea cpe 2_3`() {
        val cpe = Cpe.parse("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")!!
        assertEquals("openbsd:openssh", cpe.productKey)
        assertEquals("8.9", cpe.concreteVersion)
        assertEquals("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", cpe.productMatchString())
        assertNull(Cpe.parse("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*")!!.concreteVersion)
        assertNull(Cpe.parse("no es un cpe"))
        assertNull(Cpe.parse("cpe:2.3:a:*:*:1:*:*:*:*:*:*:*"))
    }
}

class VersionMatcherTest {
    private val range = StoredCriterion(version = "*", endExcluding = "9.3")
    private val exact = StoredCriterion(version = "7.4")

    @Test
    fun `rango, exacta y combinada`() {
        assertEquals(MatchConfidence.CONFIRMED_VERSION, VersionMatcher.evaluate(listOf(range), "8.9"))
        assertNull(VersionMatcher.evaluate(listOf(range), "9.3"))
        assertEquals(MatchConfidence.CONFIRMED_VERSION, VersionMatcher.evaluate(listOf(exact), "7.4"))
        assertNull(VersionMatcher.evaluate(listOf(exact), "7.5"))
        assertEquals(MatchConfidence.PROBABLE, VersionMatcher.evaluate(listOf(range.copy(combined = true)), "8.0"))
        assertEquals(MatchConfidence.PROBABLE, VersionMatcher.evaluate(listOf(StoredCriterion(version = "*")), "8.0"))
        assertEquals(MatchConfidence.PRODUCT_ONLY, VersionMatcher.evaluate(listOf(range), null))
        assertNull(VersionMatcher.evaluate(emptyList(), "1.0"))
    }
}

private val NVD_PAGE = """
{"resultsPerPage":3,"startIndex":0,"totalResults":3,"vulnerabilities":[
 {"cve":{"id":"CVE-2023-38408","published":"2023-07-20T03:15:10.170",
  "descriptions":[{"lang":"en","value":"PKCS#11 feature in ssh-agent allows remote code execution."},{"lang":"es","value":"Ejecución remota de código en ssh-agent."}],
  "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
  "weaknesses":[{"description":[{"lang":"en","value":"CWE-428"}]}],
  "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionEndExcluding":"9.3"}]}]}],
  "references":[{"url":"https://www.openssh.com/txt/release-9.3p2"}]}},
 {"cve":{"id":"CVE-2017-15906","published":"2017-10-26T03:29:00.193",
  "descriptions":[{"lang":"en","value":"Old bug."}],
  "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.3,"baseSeverity":"MEDIUM"}}]},
  "configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:7.5:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2024-0001","published":"2024-01-01T00:00:00.000",
  "descriptions":[{"lang":"en","value":"Only on some OS."}],
  "metrics":{},
  "configurations":[{"operator":"AND","nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionEndIncluding":"9.0"}]},{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}]}]}]}}
]}
"""

private val KEV = """{"vulnerabilities":[{"cveID":"CVE-2023-38408","dateAdded":"2024-05-01","knownRansomwareCampaignUse":"Unknown"}]}"""
private val EPSS = """{"status":"OK","data":[{"cve":"CVE-2023-38408","epss":"0.81","percentile":"0.99"}]}"""

private class MemoryCache(private val now: () -> Long) : VulnCache {
    val map = mutableMapOf<String, CachedValue>()
    override suspend fun get(key: String) = map[key]
    override suspend fun put(key: String, value: String) {
        map[key] = CachedValue(value, now())
    }
}

private class FakeFetcher(var offline: Boolean = false) : HttpFetcher {
    val urls = mutableListOf<String>()
    override suspend fun get(url: String, headers: Map<String, String>): HttpResponse {
        if (offline) throw IOException("sin red")
        urls += url
        return when {
            url.startsWith(NvdClient.BASE + "/cves") -> HttpResponse(200, NVD_PAGE)
            url.startsWith(NvdClient.BASE + "/cpes") -> HttpResponse(
                200,
                """{"products":[{"cpe":{"cpeName":"cpe:2.3:a:lighttpd:lighttpd:1.4.59:*:*:*:*:*:*:*"}},{"cpe":{"cpeName":"cpe:2.3:a:lighttpd:lighttpd:1.4.60:*:*:*:*:*:*:*"}},{"cpe":{"cpeName":"cpe:2.3:a:other:plugin:1:*:*:*:*:*:*:*"}}]}""",
            )
            url.startsWith(KevClient.URL) -> HttpResponse(200, KEV)
            url.startsWith(EpssClient.URL) -> HttpResponse(200, EPSS)
            else -> HttpResponse(404, "")
        }
    }
}

class VulnerabilityServiceTest {
    private var now = 1_000_000_000_000L
    private val noWait = WindowRateLimiter(1000, 1, sleep = {})

    private fun service(fetcher: FakeFetcher, cache: MemoryCache = MemoryCache { now }) = VulnerabilityService(
        nvd = NvdClient(fetcher, apiKey = { null }, limiterFor = { noWait }, backoff = {}),
        kev = KevClient(fetcher),
        epss = EpssClient(fetcher),
        cache = cache,
        clock = { now },
    ) to cache

    @Test
    fun `openssh 8_9 afectado por el cve del rango, con kev y epss`() = runTest {
        val fetcher = FakeFetcher()
        val (svc, _) = service(fetcher)
        val report = svc.lookup(VulnLookup("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", "OpenSSH", "8.9p1"))

        assertEquals(3, report.productCveCount)
        val ids = report.matches.map { it.cve.id }
        assertEquals(listOf("CVE-2023-38408", "CVE-2024-0001"), ids, "7.5 exacta no afecta a 8.9")
        val top = report.matches.first()
        assertEquals(MatchConfidence.CONFIRMED_VERSION, top.confidence)
        assertEquals(CvssSeverity.CRITICAL, top.cve.severity)
        assertEquals(9.8, top.cve.cvss!!.baseScore)
        assertEquals("Ejecución remota de código en ssh-agent.", top.cve.descriptionEs)
        assertNotNull(top.cve.kev)
        assertEquals(0.81, top.cve.epss!!.score)
        assertEquals(MatchConfidence.PROBABLE, report.matches[1].confidence, "Nodo AND: probable")
        assertEquals(1, report.kevCount)
        assertEquals(CvssSeverity.CRITICAL, report.highestSeverity)
    }

    @Test
    fun `solo se envia el cpe del producto, nunca la ip ni la version`() = runTest {
        val fetcher = FakeFetcher()
        service(fetcher).first.lookup(VulnLookup("cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*", null, null))
        val nvdUrl = fetcher.urls.first { it.contains("/cves/") }
        assertTrue(nvdUrl.contains("virtualMatchString=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh%3A*"))
        assertFalse(fetcher.urls.any { it.contains("192.168") })
    }

    @Test
    fun `backport de distribucion rebaja a probable`() = runTest {
        val report = service(FakeFetcher()).first.lookup(VulnLookup("cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*", null, null, backportRisk = true))
        assertTrue(report.matches.none { it.confidence == MatchConfidence.CONFIRMED_VERSION })
    }

    @Test
    fun `sin version solo informa del numero de cve`() = runTest {
        val report = service(FakeFetcher()).first.lookup(VulnLookup("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "OpenSSH", null))
        assertEquals(3, report.productCveCount)
        assertTrue(report.affecting.isEmpty())
    }

    @Test
    fun `cache valida evita llamadas y sin red usa la caducada`() = runTest {
        val fetcher = FakeFetcher()
        val (svc, cache) = service(fetcher)
        val lookup = VulnLookup("cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*", null, null)
        svc.lookup(lookup)
        val calls = fetcher.urls.size
        svc.lookup(lookup)
        assertEquals(calls, fetcher.urls.size, "Segunda consulta desde caché")

        now += VulnerabilityService.NVD_TTL + 1
        fetcher.offline = true
        val (offlineSvc, _) = service(fetcher, cache)
        val report = offlineSvc.lookup(lookup)
        assertTrue(report.fromCache)
        assertNotNull(report.error)
        assertEquals(2, report.matches.size)
    }

    @Test
    fun `sin red ni cache informa del error`() = runTest {
        val report = service(FakeFetcher(offline = true)).first.lookup(VulnLookup("cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*", null, null))
        assertEquals("sin conexión con la base de datos de vulnerabilidades", report.error)
        assertTrue(report.matches.isEmpty())
    }

    @Test
    fun `resuelve el cpe por nombre cuando la firma no lo trae`() = runTest {
        val fetcher = FakeFetcher()
        val report = service(fetcher).first.lookup(VulnLookup(null, "lighttpd", "1.4.59"))
        assertEquals("cpe:2.3:a:lighttpd:lighttpd:1.4.59:*:*:*:*:*:*:*", report.cpe)
    }
}

class RateLimiterTest {
    @Test
    fun `cinco peticiones por ventana`() = runTest {
        var now = 0L
        val waits = mutableListOf<Long>()
        val limiter = WindowRateLimiter(5, 30_000, clock = { now }, sleep = { waits += it; now += it })
        repeat(6) { limiter.acquire() }
        assertEquals(1, waits.size)
        assertTrue(waits.single() >= 30_000)
    }
}
