// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.PortObservation
import com.wgnetaudit.core.model.discovery.ServiceFingerprint
import com.wgnetaudit.core.model.discovery.TlsInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

/** Puerto a identificar y su resultado. */
data class FingerprintTarget(val ip: Ipv4Address, val port: PortObservation)

data class FingerprintResult(val ip: Ipv4Address, val port: PortObservation)

/**
 * Pipeline de identificación de servicios (SPEC-001 FR-FP-01), de menos a más intrusivo:
 * 1. Análisis TLS en puertos TLS habituales (y en puertos desconocidos que no hablan en claro).
 * 2. Banner: lo que el servicio envía al conectar.
 * 3. Sondas específicas del puerto (HTTP, RTSP, Redis, SMB, MQTT…).
 * 4. Respaldo genérico (cabecera `Server`, título) si ninguna firma casa.
 */
class ServiceFingerprinter(
    private val connector: ServiceConnector,
    private val tls: (Ipv4Address, Int) -> TlsInfo?,
    private val bannerWaitMs: Int,
    private val db: SignatureDb = SignatureDb.default,
) {
    @OptIn(ExperimentalCoroutinesApi::class)
    fun identifyAll(targets: List<FingerprintTarget>, concurrency: Int, onDone: () -> Unit = {}): Flow<FingerprintResult> = channelFlow {
        val io = Dispatchers.IO.limitedParallelism(concurrency)
        val permits = Semaphore(concurrency)
        for (target in targets) {
            launch {
                val fingerprint = permits.withPermit {
                    withContext(io) { runCatching { identify(target.ip, target.port.port, target.port.serviceHint) }.getOrNull() }
                }
                onDone()
                if (fingerprint != null) send(FingerprintResult(target.ip, target.port.copy(fingerprint = fingerprint)))
            }
        }
    }

    /** Identifica un puerto TCP abierto; nulo si no se pudo conectar o el puerto no se sondea. Bloqueante. */
    fun identify(host: Ipv4Address, port: Int, hint: String?): ServiceFingerprint? {
        if (port in NO_PROBE_PORTS) return null
        val hostText = host.toString()
        var tlsInfo: TlsInfo? = if (port in TLS_PORTS) tls(host, port) else null
        var useTls = tlsInfo != null
        val evidence = Evidence()

        // 2. Banner (servicios que hablan primero).
        if (!useTls && port !in CLIENT_FIRST_PORTS) {
            val exchange = connector.exchange(host, port, tls = false, bannerWaitMs = bannerWaitMs, payload = null) ?: return null
            if (exchange.banner.isNotEmpty()) {
                evidence.add(exchange.bannerText)
                db.bannerProbe?.let { probe -> db.match(probe, exchange.bannerText) }?.let { match ->
                    val followed = match.nextProbe?.let { runFollowUp(it, host, port, hostText) }
                    return finish(merge(match.fingerprint, followed), tlsInfo, evidence)
                }
            }
        }

        // 3. Sondas específicas: se ejecutan todas las del puerto y se combinan (p. ej. SMBv1 + SMB2).
        var probes = db.probesFor(port)
        if (probes.isEmpty() && evidence.isEmpty()) probes = db.fallbackProbes
        var best: ServiceFingerprint? = null
        var genericHttp: ServiceFingerprint? = null
        for (probe in probes) {
            val result = runProbe(probe, host, port, hostText, useTls, evidence) ?: continue
            if (result.generic) {
                if (genericHttp == null) genericHttp = result.fingerprint
            } else {
                best = merge(best, result.fingerprint)
            }
        }

        // 1b. Puerto desconocido sin respuesta en claro: ¿es TLS?
        if (best == null && genericHttp == null && tlsInfo == null && evidence.isEmpty()) {
            tlsInfo = tls(host, port)
            if (tlsInfo != null) {
                useTls = true
                for (probe in db.fallbackProbes) {
                    val result = runProbe(probe, host, port, hostText, true, evidence) ?: continue
                    if (result.generic) genericHttp = genericHttp ?: result.fingerprint else best = merge(best, result.fingerprint)
                }
            }
        }

        val chosen = best ?: genericHttp
        return when {
            chosen != null -> finish(chosen.copy(service = secureService(chosen.service, useTls)), tlsInfo, evidence)
            tlsInfo != null -> ServiceFingerprint(service = secureService(hint, true) ?: "ssl", tls = tlsInfo, confidence = Confidence.LOW)
            !evidence.isEmpty() -> ServiceFingerprint(service = hint, evidence = evidence.text(), confidence = Confidence.LOW)
            else -> null
        }
    }

    private class ProbeResult(val fingerprint: ServiceFingerprint, val generic: Boolean)

    private fun runProbe(probe: Probe, host: Ipv4Address, port: Int, hostText: String, tls: Boolean, evidence: Evidence): ProbeResult? {
        val exchange = connector.exchange(
            host,
            port,
            tls = tls,
            bannerWaitMs = if (probe.readBannerFirst) bannerWaitMs else 0,
            payload = probe.payloadFor(hostText, port),
        ) ?: return null
        if (exchange.response.isEmpty()) return null
        val text = exchange.responseText
        evidence.add(text)
        probe.decoder?.let { decoder ->
            return BinaryDecoders.decode(decoder, exchange.banner, exchange.response)?.let { ProbeResult(it, generic = false) }
        }
        db.match(probe, text)?.let { match ->
            val extra = HttpAnalyzer.extras(text)
            val fp = match.fingerprint
            return ProbeResult(fp.copy(extraInfo = joinExtras(fp.extraInfo, extra)), generic = false)
        }
        return HttpAnalyzer.analyze(text, tls)?.let { ProbeResult(it, generic = true) }
    }

    private fun runFollowUp(id: String, host: Ipv4Address, port: Int, hostText: String): ServiceFingerprint? {
        val probe = db.probe(id) ?: return null
        val exchange = connector.exchange(host, port, tls = false, bannerWaitMs = bannerWaitMs, payload = probe.payloadFor(hostText, port))
            ?: return null
        probe.decoder?.let { return BinaryDecoders.decode(it, exchange.banner, exchange.response) }
        return db.match(probe, exchange.responseText)?.fingerprint
    }

    private fun finish(fp: ServiceFingerprint?, tlsInfo: TlsInfo?, evidence: Evidence): ServiceFingerprint? =
        fp?.copy(tls = tlsInfo ?: fp.tls, evidence = evidence.text())

    private fun secureService(service: String?, tls: Boolean): String? = when {
        !tls || service == null -> service
        service == "http" -> "https"
        service.endsWith("s") || service == "ssl" -> service
        else -> "$service/tls"
    }

    /** Combina dos identificaciones del mismo puerto: la de más confianza manda y se suman los extras. */
    private fun merge(a: ServiceFingerprint?, b: ServiceFingerprint?): ServiceFingerprint? {
        if (a == null) return b
        if (b == null) return a
        val (main, other) = if (b.confidence > a.confidence) b to a else a to b
        return main.copy(
            product = main.product ?: other.product,
            version = main.version ?: other.version,
            os = main.os ?: other.os,
            deviceType = main.deviceType ?: other.deviceType,
            cpe = (main.cpe + other.cpe).distinct(),
            extraInfo = joinExtras(main.extraInfo, other.extraInfo),
        )
    }

    private fun joinExtras(a: String?, b: String?): String? =
        listOfNotNull(a, b).flatMap { it.split(" · ") }.distinct().joinToString(" · ").ifEmpty { null }

    /** Evidencia para el modo experto: primer texto recibido, legible y recortado a 2 KB (FR-FP-03). */
    private class Evidence {
        private var first: String? = null
        fun add(text: String) {
            if (first == null && text.isNotEmpty()) first = text
        }
        fun isEmpty() = first == null
        fun text(): String? = first?.take(MAX_EVIDENCE)?.map { c -> if (c == '\n' || c == '\r' || c == '\t' || c in ' '..'~' || c.code in 0xA0..0xFF) c else '·' }
            ?.joinToString("")?.trim()?.ifEmpty { null }
    }

    companion object {
        private const val MAX_EVIDENCE = 2048

        /** Puertos TLS habituales: se analiza TLS antes que nada. */
        val TLS_PORTS = setOf(443, 465, 636, 853, 993, 995, 2376, 4443, 5001, 6443, 7443, 8006, 8443, 8883, 9443)

        /** Protocolos en los que el cliente habla primero: no se espera banner. */
        val CLIENT_FIRST_PORTS = setOf(
            53, 80, 81, 139, 445, 554, 631, 1400, 1883, 2375, 3000, 5000, 5357, 5601, 6379, 7000, 7547, 8000, 8008,
            8009, 8060, 8080, 8081, 8088, 8089, 8123, 8181, 8200, 8554, 8888, 8899, 9000, 9090, 9200, 9999, 10000,
            11211, 32400, 49152, 49153, 52869,
        )

        /**
         * Puertos que no se tocan (FR-FP-05): enviar datos a 9100/515 puede imprimir una página y conectar
         * a ADB (5555) muestra un aviso en la pantalla del otro dispositivo.
         */
        val NO_PROBE_PORTS = setOf(515, 5555, 9100, 62078)
    }
}
