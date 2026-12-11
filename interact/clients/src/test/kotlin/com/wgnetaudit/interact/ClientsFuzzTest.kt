// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.interact.ftp.FtpClient
import com.wgnetaudit.interact.ftp.FtpListing
import com.wgnetaudit.interact.mqtt.MqttCodec
import com.wgnetaudit.interact.net.HttpUrl
import com.wgnetaudit.interact.net.MiniHttpClient
import com.wgnetaudit.interact.net.MiniXml
import com.wgnetaudit.interact.onvif.OnvifClient
import com.wgnetaudit.interact.upnp.IgdClient
import java.io.IOException
import com.wgnetaudit.interact.iot.EsphomeClient
import com.wgnetaudit.interact.net.SafeJson
import com.wgnetaudit.interact.netbios.NetbiosClient
import com.wgnetaudit.interact.rtsp.Authorization
import com.wgnetaudit.interact.rtsp.Sdp
import com.wgnetaudit.interact.snmp.SnmpBer
import org.junit.jupiter.api.Test
import kotlin.random.Random

/**
 * Fuzzing de los parsers de los clientes interactivos (SPEC-001 FR-INT-06, NFR-07): con entradas
 * aleatorias o mutadas solo pueden lanzar las excepciones de formato previstas.
 */
class ClientsFuzzTest {
    private val random = Random(20261116)

    private fun mutate(base: ByteArray): ByteArray {
        val bytes = base + random.nextBytes(random.nextInt(0, 64))
        repeat(random.nextInt(0, 6)) { if (bytes.isNotEmpty()) bytes[random.nextInt(bytes.size)] = random.nextInt(256).toByte() }
        return bytes.copyOf(random.nextInt(0, bytes.size + 1))
    }

    private fun text(samples: List<String>): String =
        mutate(samples.random(random).toByteArray()).toString(Charsets.ISO_8859_1)

    @Test
    fun `respuestas snmp`() {
        val valid = SnmpBer.encodeRequest(1, "public", SnmpBer.GET_NEXT, 42, listOf("1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.9.9"))
        repeat(50_000) {
            val bytes = if (random.nextInt(4) == 0) random.nextBytes(random.nextInt(0, 200)) else mutate(valid)
            try {
                SnmpBer.decode(bytes).varBinds.forEach { it.value.display() }
            } catch (_: ProtocolException) {
            }
        }
    }

    @Test
    fun `sdp, digest y listados ftp`() {
        val sdp = listOf("v=0\r\ns=Cam\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\n", "m=audio 0 RTP/AVP\r\na=rtpmap:x\r\n")
        val digest = listOf("realm=\"a\", nonce=\"b\", qop=\"auth\"", "realm=\"a\\\"b\", nonce=x,opaque=\"", "=,,=\"")
        val lists = listOf(
            "drwxr-xr-x 2 0 0 4096 Jan 01 2024 pub",
            "lrwxrwxrwx 1 root 7 Feb 10 09:00 sd -> /mnt/sd",
            "01-15-24  09:30AM       <DIR>          Fotos",
            "type=file;size=10;modify=x; a",
        )
        val replies = listOf("257 \"/a\"\"b\"", "229 (|||6446|)", "227 (1,2,3,4,5,6)")
        repeat(20_000) {
            Sdp.parse(text(sdp))
            Authorization.parseParams(text(digest))
            FtpListing.parseList(text(lists))
            FtpListing.parseMlsd(text(lists))
            val r = text(replies)
            FtpClient.parsePwd(r)
            FtpClient.parseEpsv(r)
            FtpClient.parsePasv(r)
            FtpClient.parseCode(r)
        }
    }

    @Test
    fun `xml, http, soap y ssdp`() {
        val xml = listOf(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"x\"><s:Body><u:R a='1'><N>&lt;&#65;</N><![CDATA[x]]></u:R></s:Body></s:Envelope>",
            "<root><URLBase>http://192.168.1.10:5000/</URLBase><device><friendlyName>R</friendlyName><serviceList><service>" +
                "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/c</controlURL></service></serviceList></device></root>",
        )
        val http = listOf(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhola",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhola\r\n0\r\n\r\n",
            "HTTP/1.1 500 X\r\n\r\n<a/>",
        )
        val ssdp = listOf("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10:5000/d.xml\r\nSERVER: x\r\n\r\n")
        val base = HttpUrl(LAN_HOST, 5000, "/d.xml")
        repeat(20_000) {
            try {
                MiniXml.parse(text(xml)).findAll("service")
            } catch (_: ProtocolException) {
            }
            try {
                IgdClient.parseDescription(text(xml), base, null)
            } catch (_: ProtocolException) {
            }
            try {
                MiniHttpClient.readResponse(LineReader(mutate(http.random(random).toByteArray()).inputStream()), 4096)
            } catch (_: IOException) {
            }
            IgdClient.parseSsdp(text(ssdp))
            base.resolve(text(listOf("/ctl/IPConn", "http://192.168.1.10:1/x", "../a?b=c")))
            OnvifClient.parseStream(text(listOf("rtsp://1.2.3.4:554/Streaming/Channels/101?a=b")), LAN_HOST)
        }
    }

    @Test
    fun `paquetes mqtt`() {
        val publish = MqttCodec.packet(MqttCodec.PUBLISH, 2, byteArrayOf(0, 3, 'a'.code.toByte(), '/'.code.toByte(), 'b'.code.toByte(), 0, 1, 'x'.code.toByte()))
        repeat(50_000) {
            val bytes = if (random.nextInt(4) == 0) random.nextBytes(random.nextInt(0, 64)) else mutate(publish)
            try {
                val packet = MqttCodec.read(bytes.inputStream(), 1024) ?: return@repeat
                when (packet.type) {
                    MqttCodec.PUBLISH -> MqttCodec.parsePublish(packet)
                    MqttCodec.CONNACK -> MqttCodec.parseConnack(packet)
                    MqttCodec.SUBACK -> MqttCodec.parseSuback(packet)
                    else -> MqttCodec.packetId(packet)
                }
            } catch (_: ProtocolException) {
            }
        }
    }

    @Test
    fun `netbios, esphome y json`() {
        val nb = ByteArray(80).also { it[2] = 0x84.toByte(); it[7] = 1 }
        val frame = EsphomeClient.frame(10, byteArrayOf(0x12, 0x04, 'l'.code.toByte(), 'u'.code.toByte(), 'z'.code.toByte(), '1'.code.toByte(), 0x08, 0x01))
        val json = listOf("""{"a":{"b":[1,2,{"c":"x"}]},"d":null}""", "[[1],[2]]")
        repeat(30_000) {
            try {
                NetbiosClient.parse(if (random.nextInt(4) == 0) random.nextBytes(random.nextInt(0, 120)) else mutate(nb))
            } catch (_: ProtocolException) {
            }
            try {
                EsphomeClient.readFrame(mutate(frame).inputStream()).second.let { com.wgnetaudit.interact.iot.Fields.parse(it) }
            } catch (_: ProtocolException) {
            }
            try {
                SafeJson.flatten(SafeJson.parse(text(json)))
            } catch (_: ProtocolException) {
            }
        }
    }
}
