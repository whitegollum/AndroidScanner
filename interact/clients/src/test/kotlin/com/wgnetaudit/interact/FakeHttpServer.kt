// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.net.UdpExchange
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.Collections
import kotlin.concurrent.thread

/** Petición HTTP recibida por [FakeHttpServer]. */
data class FakeRequest(val method: String, val path: String, val headers: Map<String, String>, val body: String)

data class FakeResponse(val status: Int = 200, val body: String = "", val headers: Map<String, String> = emptyMap())

/** Servidor HTTP falso en 127.0.0.1 que atiende varias conexiones (una petición por conexión). */
class FakeHttpServer(private val handler: (FakeRequest) -> FakeResponse) : AutoCloseable {
    private val server = ServerSocket(0, 8, InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort
    val requests: MutableList<FakeRequest> = Collections.synchronizedList(mutableListOf())

    init {
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val socket = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                }
                socket.use {
                    val input = BufferedInputStream(it.getInputStream())
                    val head = readLine(input)
                    val headers = LinkedHashMap<String, String>()
                    while (true) {
                        val line = readLine(input)
                        if (line.isEmpty()) break
                        headers[line.substringBefore(':').trim().lowercase()] = line.substringAfter(':').trim()
                    }
                    val length = headers["content-length"]?.toInt() ?: 0
                    val body = ByteArray(length).also { b -> var r = 0; while (r < length) r += input.read(b, r, length - r) }
                    val parts = head.split(' ')
                    val request = FakeRequest(parts[0], parts[1], headers, body.toString(Charsets.UTF_8))
                    requests += request
                    val response = handler(request)
                    val bytes = response.body.toByteArray(Charsets.UTF_8)
                    val out = StringBuilder("HTTP/1.1 ${response.status} X\r\nContent-Length: ${bytes.size}\r\n")
                    response.headers.forEach { (k, v) -> out.append("$k: $v\r\n") }
                    out.append("\r\n")
                    it.getOutputStream().write(out.toString().toByteArray(Charsets.UTF_8) + bytes)
                    it.getOutputStream().flush()
                }
            }
        }
    }

    private fun readLine(input: BufferedInputStream): String {
        val buf = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0 || b == '\n'.code) break
            buf.write(b)
        }
        return buf.toString(Charsets.UTF_8.name()).removeSuffix("\r")
    }

    override fun close() = server.close()
}

/** UDP falso: devuelve las respuestas programadas y guarda lo enviado. */
class FakeUdp(private val respond: (port: Int, payload: String) -> List<String>) : UdpExchange {
    val sent = mutableListOf<String>()

    override fun exchange(host: Ipv4Address, port: Int, payload: ByteArray, multicastGroup: String?, windowMs: Int): List<ByteArray> {
        val text = payload.toString(Charsets.UTF_8)
        sent += text
        return respond(port, text).map { it.toByteArray(Charsets.UTF_8) }
    }
}
