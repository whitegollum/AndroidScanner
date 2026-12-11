// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.model.discovery

/**
 * Tipo de dispositivo (SPEC-001 FR-DISC-04, FR-FP-04) a partir de servicios mDNS, tipo UPnP, nombres,
 * servicios identificados en los puertos y, como último recurso, puertos característicos.
 */
object DeviceTypeClassifier {

    fun classify(host: Host): DeviceType {
        if (host.isGateway) return DeviceType.ROUTER
        if (host.isSelf) return DeviceType.PHONE

        // Lo que dicen los servicios identificados, empezando por los de más confianza.
        host.ports.mapNotNull { it.fingerprint }
            .filter { it.deviceType != null }
            .maxByOrNull { it.confidence.ordinal }
            ?.let { return it.deviceType!! }

        val types = host.services.map { it.type.lowercase() }.toSet()
        val upnpType = host.upnp?.deviceType?.lowercase().orEmpty()
        val text = (host.names.map { it.name } + listOfNotNull(host.displayName, host.vendorModel))
            .joinToString(" ").lowercase()

        return when {
            types.any { it.startsWith("_ipp") || it.startsWith("_printer") || it.startsWith("_pdl-datastream") } ||
                upnpType.contains("printer") -> DeviceType.PRINTER
            upnpType.contains("internetgatewaydevice") -> DeviceType.ROUTER
            types.any { it.startsWith("_googlecast") || it.startsWith("_androidtvremote") } ||
                upnpType.contains("mediarenderer") && text.contains("tv") -> DeviceType.TV
            types.any { it.startsWith("_raop") || it.startsWith("_spotify-connect") || it.startsWith("_sonos") } ||
                upnpType.contains("zoneplayer") -> DeviceType.SPEAKER
            types.any { it.startsWith("_airplay") } -> DeviceType.TV
            upnpType.contains("mediarenderer") -> DeviceType.TV
            types.any { it.startsWith("_rtsp") || it.startsWith("_onvif") } ||
                upnpType.contains("networkcamera") || text.containsAny("camera", "cam-", "ipcam") -> DeviceType.CAMERA
            types.any { it.startsWith("_hap") || it.startsWith("_matter") || it.startsWith("_hue") } ||
                text.containsAny("esp32", "esp8266", "tasmota", "shelly", "tuya") -> DeviceType.IOT
            upnpType.contains("mediaserver") || text.containsAny("nas", "synology", "diskstation", "qnap") -> DeviceType.NAS
            text.containsAny("playstation", "xbox", "nintendo") -> DeviceType.GAME_CONSOLE
            types.any { it.startsWith("_companion-link") || it.startsWith("_apple-mobdev") } ||
                text.containsAny("iphone", "ipad", "android", "galaxy", "pixel", "redmi", "xiaomi") -> DeviceType.PHONE
            types.any { it.startsWith("_smb") || it.startsWith("_ssh") || it.startsWith("_workstation") || it.startsWith("_rdp") } ||
                host.netbiosGroup != null || text.containsAny("macbook", "desktop-", "laptop") -> DeviceType.COMPUTER
            else -> fromPorts(host)
        }
    }

    /** Puertos característicos, solo si no hay ninguna otra pista. */
    private fun fromPorts(host: Host): DeviceType {
        val tcp = host.openPorts.filter { it.protocol == Protocol.TCP }.map { it.port }.toSet()
        val wsd = host.ports.firstOrNull { it.port == WSD_PORT && it.protocol == Protocol.UDP }?.detail.orEmpty().lowercase()
        return when {
            "networkvideotransmitter" in wsd -> DeviceType.CAMERA
            "print" in wsd -> DeviceType.PRINTER
            tcp.any { it in PRINTER_PORTS } -> DeviceType.PRINTER
            tcp.any { it in CAMERA_PORTS } -> DeviceType.CAMERA
            62078 in tcp -> DeviceType.PHONE
            8008 in tcp && 8009 in tcp -> DeviceType.TV
            1400 in tcp -> DeviceType.SPEAKER
            3389 in tcp || 445 in tcp || 139 in tcp -> DeviceType.COMPUTER
            1883 in tcp || 8883 in tcp -> DeviceType.IOT
            else -> DeviceType.UNKNOWN
        }
    }

    private const val WSD_PORT = 3702
    private val PRINTER_PORTS = setOf(9100, 631, 515)
    private val CAMERA_PORTS = setOf(554, 8554, 37777, 34567)

    private fun String.containsAny(vararg needles: String) = needles.any { contains(it) }
}
