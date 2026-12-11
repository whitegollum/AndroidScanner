// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.rtsp

import com.wgnetaudit.interact.FakeServer
import com.wgnetaudit.interact.LAN_HOST
import com.wgnetaudit.interact.LoopbackSockets
import com.wgnetaudit.interact.ServerConn
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RtspClientTest {
    private val sdp = """
        v=0
        o=- 0 0 IN IP4 0.0.0.0
        s=Media Presentation
        t=0 0
        m=video 0 RTP/AVP 96
        a=rtpmap:96 H264/90000
        a=control:trackID=1
        a=x-dimensions:1920,1080
        m=audio 0 RTP/AVP 8
        a=control:trackID=2
    """.trimIndent().replace("\n", "\r\n") + "\r\n"

    /** Lee una petición completa y devuelve sus líneas. */
    private fun ServerConn.request(method: String): List<String> {
        val lines = mutableListOf(expect(method))
        while (true) {
            val line = reader.readLine() ?: break
            if (line.isEmpty()) break
            lines += line
        }
        return lines
    }

    private fun ServerConn.reply(status: String, cseq: String, headers: List<String> = emptyList(), body: String = "") {
        send("RTSP/1.0 $status")
        send(cseq)
        headers.forEach { send(it) }
        if (body.isNotEmpty()) send("Content-Length: ${body.toByteArray().size}")
        send("")
        if (body.isNotEmpty()) {
            writer.print(body)
            writer.flush()
        }
    }

    @Test
    fun `options y describe con digest`() {
        var authHeader = ""
        val server = FakeServer { c ->
            val opt = c.request("OPTIONS rtsp://192.168.1.10:")
            c.reply("200 OK", opt.first { it.startsWith("CSeq") }, listOf("Public: OPTIONS, DESCRIBE, SETUP, PLAY", "Server: Hipcam RealServer/V1.0"))
            val d1 = c.request("DESCRIBE")
            c.reply("401 Unauthorized", d1.first { it.startsWith("CSeq") }, listOf("WWW-Authenticate: Digest realm=\"Cam\", nonce=\"abc123\""))
            val d2 = c.request("DESCRIBE")
            authHeader = d2.first { it.startsWith("Authorization") }
            c.reply("200 OK", d2.first { it.startsWith("CSeq") }, listOf("Content-Type: application/sdp"), sdp)
        }
        server.use {
            val client = RtspClient(LAN_HOST, server.port, sockets = LoopbackSockets, cnonce = { "c" })
            val options = client.options("/")
            assertEquals(200, options.status)
            assertEquals("Hipcam RealServer/V1.0", options.header("server"))
            val described = client.describe("live/ch0", Credentials("admin", "secreto"))
            assertEquals(200, described.status)
            val session = Sdp.parse(described.body)
            assertEquals("Media Presentation", session.name)
            assertEquals(SdpTrack("video", "H264", 90000, "trackID=1", "1920x1080"), session.tracks[0])
            assertEquals("PCMA", session.tracks[1].codec)
            client.close()
            server.finish()
        }
        assertTrue(authHeader.startsWith("Authorization: Digest username=\"admin\", realm=\"Cam\", nonce=\"abc123\""), authHeader)
        assertTrue("uri=\"rtsp://192.168.1.10:" in authHeader)
    }

    @Test
    fun `digest de la rfc 2617 y basic`() {
        val params = Authorization.parseParams("realm=\"testrealm@host.com\", qop=\"auth,auth-int\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"")
        val header = Authorization.digest(params, "GET", "/dir/index.html", Credentials("Mufasa", "Circle Of Life"), "0a4f113b")!!
        assertTrue("response=\"6629fae49393a05397450978507c4ef1\"" in header, header)
        assertTrue("qop=auth, nc=00000001, cnonce=\"0a4f113b\"" in header)
        assertEquals(
            "Basic YWRtaW46MTIzNA==",
            Authorization.build(listOf("Basic realm=\"x\""), "DESCRIBE", "rtsp://h/", Credentials("admin", "1234"), "c"),
        )
    }

    @Test
    fun `url de reproduccion con credenciales codificadas`() {
        assertEquals("rtsp://192.168.1.10:554/live", RtspClient.playbackUrl(LAN_HOST, 554, "live", null))
        assertEquals(
            "rtsp://ad%40min:p%3Ass%20w@192.168.1.10:8554/s?x=1",
            RtspClient.playbackUrl(LAN_HOST, 8554, "/s?x=1", Credentials("ad@min", "p:ss w")),
        )
        assertEquals("Credentials(user=a, password=***)", Credentials("a", "b").toString())
    }
}
