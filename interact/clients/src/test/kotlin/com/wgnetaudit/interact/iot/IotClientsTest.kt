// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.iot

import com.wgnetaudit.interact.FakeHttpServer
import com.wgnetaudit.interact.FakeResponse
import com.wgnetaudit.interact.FakeServer
import com.wgnetaudit.interact.LAN_HOST
import com.wgnetaudit.interact.LoopbackSockets
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.net.SafeJson
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream

class IotClientsTest {
    @Test
    fun `cast lee eureka_info sin autenticacion`() {
        FakeHttpServer { req ->
            assertTrue(req.path.startsWith("/setup/eureka_info"))
            FakeResponse(
                body = """{"name":"Salón","build_version":"1.56.500000","ssid":"MiWifi","signal_level":-48,"uptime":3600.5,""" +
                    """"device_info":{"manufacturer":"Xiaomi","model_name":"MiTV-MOOR2","mac_address":"AA:BB:CC:00:11:22"},"timezone":"Europe/Madrid"}""",
            )
        }.use { server ->
            val r = CastClient(LAN_HOST, server.port, sockets = LoopbackSockets).info()
            val h = r.highlights.toMap()
            assertEquals("Salón", h["name"])
            assertEquals("MiTV-MOOR2", h["model"])
            assertEquals("1.56.500000", h["firmware"])
            assertEquals("MiWifi", h["ssid"])
            assertEquals("Europe/Madrid", h["timezone"])
            assertTrue(r.raw.contains("device_info.mac_address" to "AA:BB:CC:00:11:22"))
        }
    }

    @Test
    fun `shelly gen2 sin autenticacion con estado abierto`() {
        FakeHttpServer { req ->
            when (req.path) {
                "/shelly" -> FakeResponse(body = """{"name":null,"id":"shellyplus1-a8032ab1","mac":"A8032AB1","model":"SNSW-001X16EU","gen":2,"ver":"1.0.8","app":"Plus1","auth_en":false}""")
                "/rpc/Shelly.GetStatus" -> FakeResponse(body = """{"wifi":{"sta_ip":"192.168.1.10","ssid":"MiWifi","rssi":-60},"cloud":{"connected":true}}""")
                else -> FakeResponse(404)
            }
        }.use { server ->
            val r = ShellyClient(LAN_HOST, server.port, sockets = LoopbackSockets).info()
            assertEquals(true, r.authDisabled)
            assertEquals("Plus1", r.highlights.toMap()["product"])
            assertEquals("2", r.highlights.toMap()["generation"])
            assertTrue(r.status!!.contains("wifi.ssid" to "MiWifi"))
            assertFalse(r.statusProtected)
            assertTrue(server.requests.all { it.method == "GET" })
        }
    }

    @Test
    fun `shelly gen1 con autenticacion`() {
        FakeHttpServer { req ->
            if (req.path == "/shelly") FakeResponse(body = """{"type":"SHSW-1","mac":"AABBCC","auth":true,"fw":"20230913"}""") else FakeResponse(401)
        }.use { server ->
            val r = ShellyClient(LAN_HOST, server.port, sockets = LoopbackSockets).info()
            assertEquals(false, r.authDisabled)
            assertNull(r.status)
            assertTrue(r.statusProtected)
            assertEquals("SHSW-1", r.highlights.toMap()["model"])
        }
    }

    private fun proto(vararg fields: Pair<Int, Any>): ByteArray {
        val out = ByteArrayOutputStream()
        fields.forEach { (f, v) ->
            when (v) {
                is String -> {
                    EsphomeClient.writeVarint(out, ((f shl 3) or 2).toLong())
                    EsphomeClient.writeVarint(out, v.toByteArray().size.toLong())
                    out.write(v.toByteArray())
                }
                is Long -> {
                    EsphomeClient.writeVarint(out, (f shl 3).toLong())
                    EsphomeClient.writeVarint(out, v)
                }
            }
        }
        return out.toByteArray()
    }

    @Test
    fun `esphome sin cifrar da la informacion del dispositivo`() {
        val server = FakeServer { conn ->
            val input = conn.socket.getInputStream()
            val out = conn.socket.getOutputStream()
            assertEquals(EsphomeClient.HELLO_REQUEST, EsphomeClient.readFrame(input).first)
            out.write(EsphomeClient.frame(EsphomeClient.HELLO_RESPONSE, proto(1 to 1L, 2 to 9L, 3 to "luz1 (esphome v2024.6.1)", 4 to "luz1")))
            assertEquals(EsphomeClient.DEVICE_INFO_REQUEST, EsphomeClient.readFrame(input).first)
            out.write(EsphomeClient.frame(7, ByteArray(0))) // un ping intermedio
            out.write(
                EsphomeClient.frame(
                    EsphomeClient.DEVICE_INFO_RESPONSE,
                    proto(2 to "luz1", 3 to "AA:BB:CC:DD:EE:FF", 4 to "2024.6.1", 5 to "Jun 20 2024, 10:00:00", 6 to "esp32dev", 13 to "Luz salón"),
                ),
            )
            out.flush()
            assertEquals(EsphomeClient.DISCONNECT_REQUEST, EsphomeClient.readFrame(input).first)
        }
        val info = EsphomeClient(LAN_HOST, server.port, sockets = LoopbackSockets).info()
        server.finish()
        assertFalse(info.encrypted)
        assertEquals("1.9", info.apiVersion)
        assertEquals("2024.6.1", info.esphomeVersion)
        assertEquals("Luz salón", info.friendlyName)
        assertEquals("AA:BB:CC:DD:EE:FF", info.mac)
        assertNull(info.usesPassword)
    }

    @Test
    fun `esphome cifrado se detecta sin leer nada`() {
        val server = FakeServer { conn ->
            EsphomeClient.readFrame(conn.socket.getInputStream())
            conn.socket.getOutputStream().write(byteArrayOf(0x01, 0x00, 0x00))
        }
        val info = EsphomeClient(LAN_HOST, server.port, sockets = LoopbackSockets).info()
        server.finish()
        assertTrue(info.encrypted)
        assertNull(info.name)
    }

    @Test
    fun `json hostil`() {
        assertThrows<ProtocolException> { SafeJson.parse("[".repeat(100)) }
        assertThrows<ProtocolException> { SafeJson.parse("{\"a\":") }
        assertEquals("x", SafeJson.path(SafeJson.parse("""{"a":{"b":"x"},"s":"[[[["}"""), "a.b"))
    }
}
