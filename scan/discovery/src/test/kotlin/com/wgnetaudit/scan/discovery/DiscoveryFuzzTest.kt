// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.common.net.Ipv4Cidr
import com.wgnetaudit.scan.discovery.codec.DnsCodec
import com.wgnetaudit.scan.discovery.codec.MalformedPacketException
import com.wgnetaudit.scan.discovery.codec.SsdpCodec
import org.junit.jupiter.api.Test
import kotlin.random.Random

/** Fuzzing de los analizadores del descubrimiento (NFR-07, §10). */
class DiscoveryFuzzTest {
    private val random = Random(7_2026)

    @Test
    fun `respuestas ssdp y xml upnp aleatorios`() {
        val prefixes = listOf("HTTP/1.1 200 OK\r\nLOCATION: ", "NOTIFY * HTTP/1.1\r\n", "<root><device><friendlyName>", "<?xml version=\"1.0\"?><!DOCTYPE ")
        repeat(10_000) {
            val text = (if (random.nextBoolean()) prefixes.random(random) else "") + String(random.nextBytes(random.nextInt(0, 500)), Charsets.ISO_8859_1)
            val bytes = text.toByteArray(Charsets.ISO_8859_1)
            SsdpCodec.decodeResponse(bytes, random.nextInt(0, bytes.size + 1))
            SsdpCodec.parseDeviceDescription(text, null)
        }
    }

    @Test
    fun `respuestas http de la descripcion upnp`() {
        val prefixes = listOf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "HTTP/1.0 200 OK\r\n\r\n", "HTTP/1.1 302\r\n\r\n")
        repeat(10_000) {
            val head = if (random.nextBoolean()) prefixes.random(random).toByteArray() else ByteArray(0)
            MiniHttpClient.parse(head + random.nextBytes(random.nextInt(0, 300)))
        }
    }

    @Test
    fun `interpretacion mdns de mensajes decodificados de bytes aleatorios`() {
        val scope = Ipv4Cidr.parse("192.168.1.0/24")
        val source = Ipv4Address.parse("192.168.1.9")
        repeat(20_000) {
            val bytes = random.nextBytes(random.nextInt(12, 300)).also { it[2] = 0x84.toByte(); it[7] = random.nextInt(0, 6).toByte() }
            try {
                MdnsDiscoverer.interpret(source, DnsCodec.decode(bytes), scope)
            } catch (_: MalformedPacketException) {
                // esperado
            }
        }
    }
}
