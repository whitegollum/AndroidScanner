// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.dns.DnsRouterClient
import com.wgnetaudit.interact.dns.DnsTransport
import com.wgnetaudit.interact.ipp.IppClient
import com.wgnetaudit.interact.ipp.IppCodec
import com.wgnetaudit.interact.rpc.NfsClient
import com.wgnetaudit.interact.rpc.NfsExport
import com.wgnetaudit.scan.discovery.codec.DnsClass
import com.wgnetaudit.scan.discovery.codec.DnsCodec
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import kotlin.random.Random

private fun ByteArrayOutputStream.u16(v: Int) {
    write(v ushr 8)
    write(v)
}

private fun ByteArrayOutputStream.u32(v: Int) {
    u16(v ushr 16)
    u16(v and 0xFFFF)
}

class IppTest {
    private fun attr(out: ByteArrayOutputStream, tag: Int, name: String, value: String) {
        out.write(tag)
        out.u16(name.length)
        out.write(name.toByteArray())
        out.u16(value.toByteArray().size)
        out.write(value.toByteArray())
    }

    private fun response(secure: Boolean): ByteArray = ByteArrayOutputStream().apply {
        write(2); write(0); u16(0); u32(1)
        write(0x01)
        attr(this, 0x47, "attributes-charset", "utf-8")
        write(0x04)
        attr(this, 0x41, "printer-make-and-model", "HP LaserJet Pro M404")
        attr(this, 0x41, "printer-firmware-string-version", "002_2310A")
        attr(this, 0x42, "printer-name", "Oficina")
        attr(this, 0x45, "printer-uri-supported", "ipp://192.168.1.10/ipp/print")
        if (secure) attr(this, 0x45, "", "ipps://192.168.1.10/ipp/print")
        attr(this, 0x44, "uri-security-supported", "none")
        attr(this, 0x30, "printer-icon", "\u0001\u0002") // octetString: se ignora
        write(0x03)
    }.toByteArray()

    @Test
    fun `peticion bien formada y respuesta con valores adicionales`() {
        val req = IppCodec.getPrinterAttributes("ipp://192.168.1.10/ipp/print")
        assertEquals(0x0B, req[3].toInt())
        assertTrue(String(req, Charsets.ISO_8859_1).contains("printer-firmware-string-version"))
        assertEquals(0x03, req.last().toInt())

        val (status, attributes) = IppCodec.decode(response(secure = true))
        assertEquals(0, status)
        assertEquals(listOf("ipp://192.168.1.10/ipp/print", "ipps://192.168.1.10/ipp/print"), attributes["printer-uri-supported"])
        assertNull(attributes["printer-icon"])
        val info = IppCodec.info(attributes)
        assertEquals("HP LaserJet Pro M404", info.makeAndModel)
        assertEquals("002_2310A", info.firmware)
        assertEquals(true, info.secure)
        assertEquals(false, IppCodec.info(IppCodec.decode(response(secure = false)).second).secure)
    }

    @Test
    fun `cliente contra impresora falsa y datos rotos`() {
        FakeServer { conn ->
            val input = DataInputStream(conn.socket.getInputStream())
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) head.append(input.read().toChar())
            check(head.startsWith("POST /ipp/print HTTP/1.1")) { head.toString() }
            check("Content-Type: application/ipp" in head)
            val length = Regex("Content-Length: (\\d+)").find(head)!!.groupValues[1].toInt()
            input.readFully(ByteArray(length))
            val body = response(secure = false)
            val out = conn.socket.getOutputStream()
            out.write("HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: ${body.size}\r\n\r\n".toByteArray())
            out.write(body)
            out.flush()
        }.use { server ->
            val info = IppClient(LAN_HOST, server.port, sockets = LoopbackSockets).info()
            assertEquals("HP LaserJet Pro M404", info?.makeAndModel)
            assertEquals(false, info?.secure)
            server.finish()
        }
        val random = Random(5)
        repeat(2_000) {
            try {
                IppCodec.decode(random.nextBytes(random.nextInt(0, 80)))
            } catch (_: ProtocolException) {
                // esperado
            }
        }
    }
}

class DnsRouterTest {
    private val gw = Ipv4Address.parse("192.168.1.1")

    /** Respuesta DNS con el mismo id y pregunta que la consulta. */
    private fun answer(query: ByteArray, rcode: Int, a: List<String> = emptyList(), txt: String? = null): ByteArray {
        val q = DnsCodec.decode(query)
        return ByteArrayOutputStream().apply {
            u16(q.id); u16(0x8180 or rcode); u16(1); u16(a.size + if (txt != null) 1 else 0); u16(0); u16(0)
            q.questions.single().name.split('.').forEach { write(it.length); write(it.toByteArray()) }
            write(0); u16(q.questions.single().type); u16(q.questions.single().qclass)
            a.forEach { ip ->
                u16(0xC00C); u16(1); u16(1); u32(60); u16(4); write(Ipv4Address.parse(ip).toBytes())
            }
            txt?.let { t ->
                u16(0xC00C); u16(16); u16(3); u32(0); u16(t.length + 1); write(t.length); write(t.toByteArray())
            }
        }.toByteArray()
    }

    private fun client(handler: (name: String, qclass: Int, query: ByteArray) -> ByteArray?) =
        DnsRouterClient(gw, transport = DnsTransport { _, payload, _ ->
            val q = DnsCodec.decode(payload).questions.single()
            handler(q.name, q.qclass, payload)
        })

    @Test
    fun `router que valida y filtra rebinding, con dnsmasq`() {
        val report = client { name, qclass, query ->
            when (name) {
                "version.bind" -> { check(qclass == DnsClass.CH); answer(query, 0, txt = "dnsmasq-2.89") }
                "example.com" -> answer(query, 0, listOf("93.184.215.14"))
                "dnssec-failed.org" -> answer(query, 2)
                else -> answer(query, 0) // rebinding filtrado: respuesta vacía
            }
        }.inspect()
        assertEquals("dnsmasq", report.version?.product)
        assertEquals("cpe:2.3:a:thekelleys:dnsmasq:2.89:*:*:*:*:*:*:*", report.version?.cpe)
        assertEquals(true, report.dnssecValidates)
        assertEquals(true, report.rebindProtected)
    }

    @Test
    fun `router sin protecciones y respaldo de sslip`() {
        val asked = mutableListOf<String>()
        val report = client { name, _, query ->
            asked += name
            when (name) {
                "version.bind" -> answer(query, 5)
                "example.com" -> answer(query, 0, listOf("93.184.215.14"))
                "dnssec-failed.org" -> answer(query, 0, listOf("96.99.227.255"))
                "10.0.0.1.nip.io" -> null // nip.io no responde
                else -> answer(query, 0, listOf("10.0.0.1"))
            }
        }.inspect()
        assertNull(report.version)
        assertEquals(false, report.dnssecValidates)
        assertEquals(false, report.rebindProtected)
        assertTrue("10.0.0.1.sslip.io" in asked)
    }

    @Test
    fun `sin salida a internet no hay veredicto y respuestas ajenas se ignoran`() {
        val offline = client { name, _, query -> if (name == "example.com") answer(query, 2) else answer(query, 0, listOf("10.0.0.1")) }.inspect()
        assertNull(offline.dnssecValidates)
        assertNull(offline.rebindProtected)
        assertTrue(offline.isEmpty)
        val wrongId = client { _, _, query -> answer(query, 0, listOf("1.2.3.4")).also { it[0] = (it[0] + 1).toByte() } }.inspect()
        assertTrue(wrongId.isEmpty)
        assertThrows<IllegalArgumentException> { DnsRouterClient(Ipv4Address.parse("8.8.8.8")) }
    }

    @Test
    fun `versiones conocidas`() {
        assertEquals("cpe:2.3:a:nlnetlabs:unbound:1.17.1:*:*:*:*:*:*:*", DnsRouterClient.parseVersion("unbound 1.17.1").cpe)
        assertEquals("BIND", DnsRouterClient.parseVersion("9.18.24-1-Debian").product)
        assertNull(DnsRouterClient.parseVersion("go away").cpe)
    }
}

class NfsTest {
    /** Lee una llamada RPC y devuelve su xid y procedimiento. */
    private fun readCall(conn: ServerConn): Pair<Int, Int> {
        val input = DataInputStream(conn.socket.getInputStream())
        val mark = input.readInt()
        val body = ByteArray(mark and 0x7FFFFFFF).also(input::readFully)
        val words = DataInputStream(body.inputStream())
        val xid = words.readInt()
        repeat(4) { words.readInt() } // tipo, versión RPC, programa, versión
        return xid to words.readInt()
    }

    private fun reply(conn: ServerConn, xid: Int, results: ByteArrayOutputStream.() -> Unit, fragmented: Boolean = false) {
        val body = ByteArrayOutputStream().apply {
            u32(xid); u32(1); u32(0); u32(0); u32(0); u32(0)
            results()
        }.toByteArray()
        val out = conn.socket.getOutputStream()
        if (fragmented) {
            val half = body.size / 2
            out.write(NfsClient.recordMark(half, last = false)); out.write(body, 0, half)
            out.write(NfsClient.recordMark(body.size - half, last = true)); out.write(body, half, body.size - half)
        } else {
            out.write(NfsClient.recordMark(body.size, last = true)); out.write(body)
        }
        out.flush()
    }

    private fun ByteArrayOutputStream.xdr(s: String) {
        val b = s.toByteArray()
        u32(b.size); write(b); repeat((4 - b.size % 4) % 4) { write(0) }
    }

    @Test
    fun `lista programas y recursos exportados`() {
        FakeServer { conn ->
            val (xid, proc) = readCall(conn)
            check(proc == 5) { "Se esperaba MOUNTPROC_EXPORT" }
            reply(conn, xid, {
                u32(1); xdr("/volume1/fotos"); u32(0) // sin clientes: cualquiera
                u32(1); xdr("/srv/backup"); u32(1); xdr("192.168.1.0/24"); u32(1); xdr("nas2"); u32(0)
                u32(0)
            }, fragmented = true)
        }.use { mountd ->
            FakeServer { conn ->
                val (xid, proc) = readCall(conn)
                check(proc == 4) { "Se esperaba PMAPPROC_DUMP" }
                reply(conn, xid, {
                    listOf(100000 to 111, 100003 to 2049, 100005 to mountd.port).forEach { (prog, port) ->
                        u32(1); u32(prog); u32(if (prog == 100005) 3 else 2); u32(6); u32(port)
                    }
                    u32(1); u32(100005); u32(1); u32(17); u32(mountd.port)
                    u32(0)
                })
            }.use { rpcbind ->
                val report = NfsClient(LAN_HOST, sockets = LoopbackSockets).inspect(rpcbind.port)
                assertEquals(listOf("rpcbind", "nfs", "mountd", "mountd"), report.programs.map { it.name })
                assertEquals("nfs v2/tcp 2049", report.programs[1].toString())
                assertEquals(
                    listOf(NfsExport("/volume1/fotos", emptyList()), NfsExport("/srv/backup", listOf("192.168.1.0/24", "nas2"))),
                    report.exports,
                )
                rpcbind.finish()
                mountd.finish()
            }
        }
    }

    @Test
    fun `sin mountd no hay lista y una respuesta ajena falla limpio`() {
        FakeServer { conn ->
            val (xid, _) = readCall(conn)
            reply(conn, xid, { u32(1); u32(100000); u32(2); u32(6); u32(111); u32(0) })
        }.use { server ->
            val report = NfsClient(LAN_HOST, sockets = LoopbackSockets).inspect(server.port)
            assertNull(report.exports)
            assertEquals(1, report.programs.size)
        }
        FakeServer { conn ->
            val (xid, _) = readCall(conn)
            reply(conn, xid + 1, { u32(0) })
        }.use { server ->
            assertThrows<IOException> { NfsClient(LAN_HOST, sockets = LoopbackSockets).inspect(server.port) }
        }
        FakeServer { conn ->
            readCall(conn)
            conn.socket.getOutputStream().apply { write(byteArrayOf(0x7F, -1, -1, -1)); flush() }
        }.use { server ->
            assertThrows<IOException> { NfsClient(LAN_HOST, sockets = LoopbackSockets).inspect(server.port) }
        }
        assertThrows<IllegalArgumentException> { NfsClient(Ipv4Address.parse("1.1.1.1")) }
        assertFalse(NfsExport("/a", listOf("x")).clients.isEmpty())
    }
}
