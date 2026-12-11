// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.wol

import com.wgnetaudit.core.common.net.AddressRanges
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/** Envía un datagrama UDP; se sustituye en los tests. */
fun interface DatagramSender {
    fun send(target: Ipv4Address, port: Int, payload: ByteArray)
}

/** Socket UDP con broadcast activado. */
object BroadcastSender : DatagramSender {
    override fun send(target: Ipv4Address, port: Int, payload: ByteArray) {
        DatagramSocket().use { socket ->
            socket.broadcast = true
            socket.send(DatagramPacket(payload, payload.size, InetAddress.getByAddress(target.toBytes()), port))
        }
    }
}

/** Wake-on-LAN (FR-INT-22): paquete mágico por broadcast en la subred actual. */
object WakeOnLan {
    const val PORT = 9
    const val REPEAT = 3
    private const val MAC_BYTES = 6
    private const val COPIES = 16
    val LIMITED_BROADCAST: Ipv4Address = Ipv4Address.parse("255.255.255.255")
    private val SEPARATORS = Regex("[:\\-. ]")

    /**
     * Normaliza una MAC (`AA-BB-CC-DD-EE-FF`, `aabb.ccdd.eeff`, `aabbccddeeff`…) a `aa:bb:cc:dd:ee:ff`. Nula si
     * no es válida, es todo ceros o es de grupo (multicast/broadcast), que no identifica a una tarjeta.
     */
    fun parseMac(text: String): String? {
        val hex = text.trim().replace(SEPARATORS, "").lowercase()
        if (hex.length != MAC_BYTES * 2 || hex.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
        val bytes = hex.chunked(2).map { it.toInt(16) }
        if (bytes.all { it == 0 } || bytes[0] and 1 != 0) return null
        return hex.chunked(2).joinToString(":")
    }

    fun magicPacket(mac: String): ByteArray {
        val normalized = requireNotNull(parseMac(mac)) { "MAC no válida: $mac" }
        val macBytes = normalized.split(':').map { it.toInt(16).toByte() }
        return ByteArray(MAC_BYTES) { 0xFF.toByte() } + List(COPIES) { macBytes }.flatten()
    }

    /** Envía el paquete [REPEAT] veces al broadcast de [subnet] y a 255.255.255.255. Solo subredes de la LAN (ETH-01). */
    fun wake(mac: String, subnet: Ipv4Cidr, sender: DatagramSender = BroadcastSender, pauseMs: Long = 100) {
        require(AddressRanges.isAuditable(subnet)) { "Solo se permiten redes locales: $subnet" }
        val packet = magicPacket(mac)
        val targets = listOf(subnet.broadcast, LIMITED_BROADCAST).distinct()
        repeat(REPEAT) { i ->
            targets.forEach { sender.send(it, PORT, packet) }
            if (i < REPEAT - 1 && pauseMs > 0) Thread.sleep(pauseMs)
        }
    }
}
