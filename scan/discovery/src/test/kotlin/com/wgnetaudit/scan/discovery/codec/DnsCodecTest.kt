// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery.codec

import com.wgnetaudit.core.common.net.Ipv4Address
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import kotlin.random.Random

class DnsCodecTest {

    /** Construye una respuesta mDNS realista con compresión de nombres. */
    private fun sampleResponse(): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) { out.write(v ushr 8 and 0xFF); out.write(v and 0xFF) }
        fun u32(v: Long) { u16((v ushr 16).toInt()); u16((v and 0xFFFF).toInt()) }
        fun name(vararg labels: String) { labels.forEach { out.write(it.length); out.write(it.toByteArray()) }; out.write(0) }

        u16(0); u16(0x8400); u16(0); u16(1); u16(0); u16(3)
        // Respuesta: _googlecast._tcp.local PTR "Tele salón._googlecast._tcp.local"
        val typeOffset = out.size()
        name("_googlecast", "_tcp", "local")
        u16(DnsType.PTR); u16(1); u32(120)
        val instance = "Tele".toByteArray()
        u16(1 + instance.size + 2); out.write(instance.size); out.write(instance); u16(0xC000 or typeOffset)
        // Adicional SRV
        val instanceOffset = out.size()
        out.write(instance.size); out.write(instance); u16(0xC000 or typeOffset)
        u16(DnsType.SRV); u16(0x8001); u32(120)
        val host = "tele-salon".toByteArray()
        u16(6 + 1 + host.size + 7); u16(0); u16(0); u16(8009); out.write(host.size); out.write(host); name("local")
        // Adicional TXT
        u16(0xC000 or instanceOffset); u16(DnsType.TXT); u16(0x8001); u32(4500)
        val txt = listOf("md=Chromecast", "fn=Tele", "flag")
        u16(txt.sumOf { it.length + 1 }); txt.forEach { out.write(it.length); out.write(it.toByteArray()) }
        // Adicional A
        name("tele-salon", "local"); u16(DnsType.A); u16(0x8001); u32(120); u16(4); out.write(byteArrayOf(192.toByte(), 168.toByte(), 1, 50))
        return out.toByteArray()
    }

    @Test
    fun `decodifica respuesta mdns con compresion`() {
        val msg = DnsCodec.decode(sampleResponse())
        assertTrue(msg.isResponse)
        assertEquals(DnsRData.Ptr("Tele._googlecast._tcp.local"), msg.answers.single().data)
        val srv = msg.additionals[0].data as DnsRData.Srv
        assertEquals(8009, srv.port)
        assertEquals("tele-salon.local", srv.target)
        val txt = msg.additionals[1].data as DnsRData.Txt
        assertEquals(mapOf("md" to "Chromecast", "fn" to "Tele", "flag" to ""), txt.keyValues())
        assertEquals(DnsRData.A(Ipv4Address.parse("192.168.1.50")), msg.additionals[2].data)
        assertEquals("tele-salon.local", msg.additionals[2].name)
    }

    @Test
    fun `codifica consulta y la vuelve a leer`() {
        val bytes = DnsCodec.encodeQuery(
            0x1234,
            listOf(DnsQuestion("_services._dns-sd._udp.local", DnsType.PTR, unicastResponse = true)),
        )
        val msg = DnsCodec.decode(bytes)
        assertEquals(0x1234, msg.id)
        assertEquals(DnsQuestion("_services._dns-sd._udp.local", DnsType.PTR, true), msg.questions.single())
    }

    @Test
    fun `nombre inverso`() {
        assertEquals("20.1.168.192.in-addr.arpa", DnsCodec.reverseName(Ipv4Address.parse("192.168.1.20")))
    }

    @Test
    fun `rechaza bucle de punteros`() {
        // Cabecera con 1 pregunta cuyo nombre es un puntero a sí mismo (offset 12).
        val bytes = byteArrayOf(0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0.toByte(), 12, 0, 1, 0, 1)
        assertThrows<MalformedPacketException> { DnsCodec.decode(bytes) }
    }

    @Test
    fun `rechaza paquetes truncados`() {
        val full = sampleResponse()
        for (cut in listOf(5, 12, 20, full.size - 3)) {
            assertThrows<MalformedPacketException> { DnsCodec.decode(full.copyOf(cut)) }
        }
    }

    @Test
    fun `entrada aleatoria nunca lanza otra cosa que MalformedPacketException`() {
        val random = Random(42)
        repeat(5_000) {
            val bytes = random.nextBytes(random.nextInt(0, 300))
            try {
                DnsCodec.decode(bytes)
            } catch (_: MalformedPacketException) {
                // esperado
            }
        }
    }
}
