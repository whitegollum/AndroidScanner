// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.scan.discovery.codec

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import kotlin.random.Random

class NbnsCodecTest {

    @Test
    fun `peticion codifica el nombre comodin`() {
        val req = NbnsCodec.encodeNodeStatusRequest(0xBEEF)
        assertEquals(50, req.size)
        assertEquals("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", String(req, 13, 32, Charsets.US_ASCII))
        assertEquals(0x21, req[47].toInt())
    }

    private fun response(mac: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) { out.write(v ushr 8 and 0xFF); out.write(v and 0xFF) }
        u16(0xBEEF); u16(0x8400); u16(0); u16(1); u16(0); u16(0)
        out.write(0x20); out.write("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".toByteArray()); out.write(0)
        u16(0x21); u16(1); u16(0); u16(0)
        val names = listOf(Triple("SALON-PC", 0x00, 0x0400), Triple("WORKGROUP", 0x00, 0x8400), Triple("SALON-PC", 0x20, 0x0400))
        u16(1 + names.size * 18 + 6)
        out.write(names.size)
        for ((name, suffix, flags) in names) {
            out.write(name.padEnd(15, ' ').toByteArray()); out.write(suffix); u16(flags)
        }
        out.write(mac)
        return out.toByteArray()
    }

    @Test
    fun `decodifica nombre de equipo, grupo y mac`() {
        val status = NbnsCodec.decodeNodeStatus(response(byteArrayOf(0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E)))
        assertEquals(0xBEEF, status.transactionId)
        assertEquals("SALON-PC", status.workstation)
        assertEquals("WORKGROUP", status.group)
        assertEquals("00:1a:2b:3c:4d:5e", status.mac)
    }

    @Test
    fun `mac a ceros (samba) se ignora`() {
        assertNull(NbnsCodec.decodeNodeStatus(response(ByteArray(6))).mac)
    }

    @Test
    fun `entrada aleatoria solo lanza MalformedPacketException`() {
        val random = Random(7)
        repeat(5_000) {
            try {
                NbnsCodec.decodeNodeStatus(random.nextBytes(random.nextInt(0, 200)))
            } catch (_: MalformedPacketException) {
                // esperado
            }
        }
        assertThrows<MalformedPacketException> { NbnsCodec.decodeNodeStatus(ByteArray(3)) }
    }
}

class SsdpCodecTest {

    @Test
    fun `decodifica respuesta a m-search`() {
        val raw = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n" +
            "SERVER: Linux/5.4 UPnP/1.1 MiniUPnPd/2.3.3\r\nST: upnp:rootdevice\r\nUSN: uuid:abc::upnp:rootdevice\r\n\r\n"
        val bytes = raw.toByteArray()
        val resp = SsdpCodec.decodeResponse(bytes, bytes.size)
        assertEquals("http://192.168.1.1:5000/rootDesc.xml", resp?.location)
        assertEquals("Linux/5.4 UPnP/1.1 MiniUPnPd/2.3.3", resp?.server)
        assertEquals("upnp:rootdevice", resp?.st)
    }

    @Test
    fun `ignora lo que no es respuesta`() {
        val bytes = "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n".toByteArray()
        assertNull(SsdpCodec.decodeResponse(bytes, bytes.size))
    }

    @Test
    fun `extrae datos del xml de descripcion`() {
        val xml = """<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
            <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
            <friendlyName>Router &amp; Wi-Fi</friendlyName><manufacturer>ASUSTeK</manufacturer>
            <modelName>RT-AX58U</modelName><modelNumber>3.0.0.4</modelNumber><UDN>uuid:1234</UDN>
            <deviceList><device><friendlyName>WANDevice</friendlyName></device></deviceList></device></root>"""
        val info = SsdpCodec.parseDeviceDescription(xml, "MiniUPnPd")
        assertNotNull(info)
        assertEquals("Router & Wi-Fi", info!!.friendlyName)
        assertEquals("ASUSTeK", info.manufacturer)
        assertEquals("RT-AX58U", info.modelName)
        assertEquals("urn:schemas-upnp-org:device:InternetGatewayDevice:1", info.deviceType)
        assertEquals("uuid:1234", info.udn)
    }

    @Test
    fun `rechaza xml con dtd o entidades (anti-xxe)`() {
        val xxe = """<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><root><friendlyName>&x;</friendlyName></root>"""
        assertNull(SsdpCodec.parseDeviceDescription(xxe, null))
    }
}
