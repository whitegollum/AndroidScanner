// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.net

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.LAN_HOST
import com.wgnetaudit.interact.LineReader
import com.wgnetaudit.interact.ProtocolException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class MiniNetTest {
    @Test
    fun `xml con espacios de nombres, entidades y cdata`() {
        val root = MiniXml.parse(
            """<?xml version="1.0"?><!-- c --><s:Envelope xmlns:s="x"><s:Body a='1 &amp; 2'>""" +
                """<u:R><Name>A &lt;b&gt; &#233;&#x41;</Name><Empty/><C><![CDATA[<raw>]]></C></u:R></s:Body></s:Envelope>""",
        )
        assertEquals("Envelope", root.name)
        assertEquals("1 & 2", root.find("Body")?.attribute("a"))
        assertEquals("A <b> éA", root.textOf("Name"))
        assertEquals("<raw>", root.textOf("C"))
        assertNull(root.textOf("Empty"))
    }

    @Test
    fun `xml rechaza doctype y entidades propias`() {
        assertThrows<ProtocolException> { MiniXml.parse("<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><a>&e;</a>") }
        assertEquals("&e;", MiniXml.parse("<a>&e;</a>").text)
        assertThrows<ProtocolException> { MiniXml.parse("<a><b></a>") }
        assertThrows<ProtocolException> { MiniXml.parse("<a>" + "<b>".repeat(100)) }
    }

    @Test
    fun `urls solo del host auditado`() {
        val base = HttpUrl(LAN_HOST, 5000, "/desc/root.xml")
        assertEquals(HttpUrl(LAN_HOST, 5000, "/ctl/IPConn"), base.resolve("/ctl/IPConn"))
        assertEquals(HttpUrl(LAN_HOST, 5000, "/desc/ctl"), base.resolve("ctl"))
        assertEquals(HttpUrl(LAN_HOST, 80, "/x?a=1"), base.resolve("http://192.168.1.10/x?a=1"))
        assertNull(base.resolve("http://192.168.1.99:5000/ctl"))
        assertNull(base.resolve("https://192.168.1.10/ctl"))
        assertNull(HttpUrl.parse("http://evil.example/", null))
        assertEquals(Ipv4Address.parse("10.0.0.5"), HttpUrl.parseAnyHost("http://10.0.0.5:8080/onvif")?.host)
    }

    @Test
    fun `respuestas http con content-length, chunked y hasta el cierre`() {
        fun read(raw: String, max: Int = MiniHttpClient.MAX_BODY) = MiniHttpClient.readResponse(LineReader(raw.byteInputStream()), max)
        assertEquals("hola", read("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhola").text)
        assertEquals("hola mundo", read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhola\r\n6;x\r\n mundo\r\n0\r\n\r\n").text)
        assertEquals("fin", read("HTTP/1.0 500 Error\r\n\r\nfin").text)
        assertEquals(200, read("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").status)
        assertThrows<ProtocolException> { read("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nx", max = 10) }
        assertThrows<ProtocolException> { read("SSH-2.0-OpenSSH\r\n") }
    }
}
