// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.fingerprint

import com.wgnetaudit.core.model.discovery.Confidence
import com.wgnetaudit.core.model.discovery.DeviceType
import com.wgnetaudit.core.model.discovery.ServiceFingerprint
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
internal data class SignatureFile(val version: Int, val license: String? = null, val probes: List<ProbeDef>)

@Serializable
internal data class ProbeDef(
    val id: String,
    val ports: List<Int> = emptyList(),
    val payload: String? = null,
    val payloadHex: String? = null,
    val readBannerFirst: Boolean = false,
    val decoder: String? = null,
    /** FR-FP-05: solo se admiten sondas que no autentican ni cambian estado. */
    val intrusiveness: String = "none",
    val matches: List<MatchDef> = emptyList(),
    /** Se usa como respaldo en puertos desconocidos que hablan HTTP. */
    val fallback: Boolean = false,
    /** Solo se ejecuta como continuación de otra firma (campo `next`). */
    val followUpOnly: Boolean = false,
)

@Serializable
internal data class MatchDef(
    val service: String,
    val pattern: String,
    val example: String,
    val product: String? = null,
    val version: String? = null,
    val extraInfo: String? = null,
    val os: String? = null,
    val deviceType: String? = null,
    val cpe: String? = null,
    val confidence: Confidence = Confidence.HIGH,
    val ignoreCase: Boolean = false,
    val next: String? = null,
)

/** Una sonda lista para usar: payload ya resuelto y patrones compilados. */
class Probe internal constructor(
    val id: String,
    val ports: Set<Int>,
    private val payloadTemplate: String?,
    private val payloadBytes: ByteArray?,
    val readBannerFirst: Boolean,
    val decoder: String?,
    val fallback: Boolean,
    val followUpOnly: Boolean,
    internal val matchers: List<Matcher>,
) {
    val sendsPayload: Boolean get() = payloadTemplate != null || payloadBytes != null

    fun payloadFor(host: String, port: Int): ByteArray? =
        payloadBytes ?: payloadTemplate?.replace("{host}", host)?.replace("{port}", port.toString())?.toByteArray(Charsets.ISO_8859_1)
}

/** Resultado de casar una respuesta con una firma, con la continuación a ejecutar si la hay. */
data class SignatureMatch(val fingerprint: ServiceFingerprint, val nextProbe: String?)

internal class Matcher(val def: MatchDef) {
    val regex: Regex = Regex(def.pattern, if (def.ignoreCase) setOf(RegexOption.IGNORE_CASE) else emptySet())

    fun match(text: String, budgetNanos: Long): SignatureMatch? {
        val result = SafeRegex.find(regex, text, budgetNanos) ?: return null
        fun expand(template: String?, cpeMode: Boolean = false): String? = template?.let {
            Regex("\\$(\\d)").replace(it) { ref ->
                val value = result.groupValues.getOrNull(ref.groupValues[1].toInt()).orEmpty().trim()
                if (cpeMode) value.ifEmpty { "*" }.replace(' ', '_').lowercase() else value
            }.trim().ifEmpty { null }
        }
        val fingerprint = ServiceFingerprint(
            service = def.service,
            product = expand(def.product),
            version = expand(def.version),
            extraInfo = expand(def.extraInfo),
            os = expand(def.os),
            deviceType = def.deviceType?.let { runCatching { DeviceType.valueOf(it) }.getOrNull() },
            cpe = listOfNotNull(expand(def.cpe, cpeMode = true)),
            confidence = def.confidence,
        )
        return SignatureMatch(fingerprint, def.next)
    }
}

/**
 * Base de firmas propia (SPEC-001 §7.4), cargada de un fichero de recursos versionado.
 * Generada por `tools/gen_signatures.py`; no deriva de Nmap (R-01).
 */
class SignatureDb internal constructor(val version: Int, val probes: List<Probe>) {

    private val byId = probes.associateBy { it.id }

    fun probe(id: String): Probe? = byId[id]

    val bannerProbe: Probe? get() = byId[BANNER_PROBE]

    /** Sondas con payload específicas para un puerto, en el orden del fichero. */
    fun probesFor(port: Int): List<Probe> =
        probes.filter { it.sendsPayload && !it.followUpOnly && port in it.ports }

    val fallbackProbes: List<Probe> get() = probes.filter { it.fallback }

    /** Primera firma de la sonda que casa con la respuesta (las firmas van de más a menos específicas). */
    fun match(probe: Probe, response: String, budgetNanos: Long = DEFAULT_BUDGET_NANOS): SignatureMatch? {
        val text = response.take(MAX_MATCH_CHARS)
        for (matcher in probe.matchers) {
            try {
                matcher.match(text, budgetNanos)?.let { return it }
            } catch (_: RegexTimeoutException) {
                // Banner hostil o patrón costoso: se descarta esta firma y se sigue (§7.4).
            }
        }
        return null
    }

    companion object {
        const val BANNER_PROBE = "banner"
        private const val RESOURCE = "services.v1.json"
        private const val MAX_MATCH_CHARS = 8 * 1024
        private const val DEFAULT_BUDGET_NANOS = 50_000_000L

        private val json = Json { ignoreUnknownKeys = true }

        val default: SignatureDb by lazy {
            val text = SignatureDb::class.java.getResourceAsStream(RESOURCE)?.bufferedReader()?.use { it.readText() }
                ?: error("No se encuentra la base de firmas $RESOURCE")
            parse(text)
        }

        internal fun parse(text: String): SignatureDb {
            val file = json.decodeFromString(SignatureFile.serializer(), text)
            val probes = file.probes.map { def ->
                require(def.intrusiveness in ALLOWED_INTRUSIVENESS) { "Sonda ${def.id}: intrusividad '${def.intrusiveness}' no permitida (FR-FP-05)" }
                Probe(
                    id = def.id,
                    ports = def.ports.toSet(),
                    payloadTemplate = def.payload,
                    payloadBytes = def.payloadHex?.let(::hexToBytes),
                    readBannerFirst = def.readBannerFirst,
                    decoder = def.decoder,
                    fallback = def.fallback,
                    followUpOnly = def.followUpOnly,
                    matchers = def.matches.map(::Matcher),
                )
            }
            return SignatureDb(file.version, probes)
        }

        private val ALLOWED_INTRUSIVENESS = setOf("none", "low")

        internal fun hexToBytes(hex: String): ByteArray {
            require(hex.length % 2 == 0) { "Hex de longitud impar" }
            return ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }
    }
}
