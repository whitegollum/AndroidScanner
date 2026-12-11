// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact

import com.wgnetaudit.interact.smb.RemoteExec
import com.wgnetaudit.interact.smb.RemoteExecUnavailable
import com.wgnetaudit.interact.smb.RemoteFiles
import com.wgnetaudit.interact.smb.RpcPipe
import com.wgnetaudit.interact.smb.SvcctlRpc
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.random.Random

/** Construye PDUs DCE/RPC de respuesta como lo haría un SCM de Windows. */
private class ScmPdu : ByteArrayOutputStream() {
    fun u8(v: Int) = write(v and 0xFF)
    fun u16(v: Int) { u8(v); u8(v ushr 8) }
    fun u32(v: Int) { u16(v and 0xFFFF); u16(v ushr 16) }

    companion object {
        fun wrap(ptype: Int, body: ByteArray, response: Boolean = true): ByteArray {
            val prefix = if (response) 8 else 0
            val total = 16 + prefix + body.size
            return ScmPdu().apply {
                u8(5); u8(0); u8(ptype); u8(0x03); u8(0x10); u8(0); u8(0); u8(0)
                u16(total); u16(0); u32(2)
                if (response) { u32(body.size); u16(0); u8(0); u8(0) }
                write(body, 0, body.size)
            }.toByteArray()
        }

        fun bindAck(): ByteArray = wrap(12, ScmPdu().apply {
            u16(4280); u16(4280); u32(0x1234)
            u16(4); write("\\PIPE\\svcctl".toByteArray(), 0, 4)
            u16(0)
            u8(1); u8(0); u8(0); u8(0)
            u16(0); u16(0)
            repeat(20) { u8(0) }
        }.toByteArray(), response = false)

        fun bindNak(): ByteArray = wrap(13, ByteArray(4), response = false)

        private fun handle(seed: Int) = ScmPdu().apply { u32(seed); repeat(16) { u8(0) } }.toByteArray()

        fun openResp(ret: Int = 0): ByteArray = wrap(2, handle(1) + le(ret))
        fun createResp(ret: Int = 0): ByteArray = wrap(2, le(0) + handle(2) + le(ret)) // tagId nulo + handle + ret
        fun retResp(ret: Int): ByteArray = wrap(2, le(ret))
        fun statusResp(state: Int, exit: Int = 0, ret: Int = 0): ByteArray =
            wrap(2, le(0x10) + le(state) + le(0) + le(exit) + le(0) + le(0) + le(0) + le(ret))

        private fun le(v: Int) = ByteArray(4).also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putInt(v) }
    }
}

private class ScmPipe(replies: List<ByteArray>) : RpcPipe {
    private val queue = ArrayDeque(replies)
    val requests = mutableListOf<ByteArray>()
    override fun transact(request: ByteArray): ByteArray { requests += request; return queue.removeFirst() }
    override fun read(): ByteArray = if (queue.isEmpty()) throw ProtocolException("sin más fragmentos") else queue.removeFirst()
    fun opnums() = requests.drop(1).map { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).getShort(22).toInt() }
}

private class FakeTempFiles(private val content: ByteArray?) : RemoteFiles {
    val deleted = mutableListOf<String>()
    override fun readTemp(name: String, max: Int): ByteArray? = content
    override fun deleteTemp(name: String) { deleted += name }
}

class SvcctlRpcTest {
    @Test
    fun `secuencia completa de un comando con salida y limpieza`() {
        val pipe = ScmPipe(
            listOf(
                ScmPdu.bindAck(),
                ScmPdu.openResp(),
                ScmPdu.createResp(),
                ScmPdu.retResp(SvcctlRpc.ERROR_SERVICE_REQUEST_TIMEOUT), // start: 1053 es normal en smbexec
                ScmPdu.statusResp(state = 1), // STOPPED → el comando terminó
                ScmPdu.statusResp(state = 1), // stop (limpieza)
                ScmPdu.retResp(0), // delete
                ScmPdu.openResp(), // closeHandle del servicio (handle+ret)
            ),
        )
        val files = FakeTempFiles("Windows IP Configuration\r\n".toByteArray())
        val exec = RemoteExec(SvcctlRpc(pipe), files, sleep = {}, random = Random(7))
        exec.connect()
        val result = exec.run("ipconfig")

        assertEquals("ipconfig", result.command)
        assertTrue(result.output.contains("Windows IP Configuration"))
        assertNull(result.note)
        assertTrue(result.serviceName.startsWith("WGnetAuditExec_"))
        // open(15), create(12), start(19), query(6), stop(1), delete(2), close(0)
        assertEquals(listOf(15, 12, 19, 6, 1, 2, 0), pipe.opnums())
        assertEquals(1, files.deleted.size) // la salida se borró
        // El binPath lleva el comando y la redirección a C$\Windows\Temp.
        val create = pipe.requests[2]
        val text = String(create, Charsets.UTF_16LE)
        assertTrue(text.contains("ipconfig") && text.contains("C:\\Windows\\Temp"))
    }

    @Test
    fun `sin salida marca la nota correspondiente`() {
        val pipe = ScmPipe(
            listOf(ScmPdu.bindAck(), ScmPdu.openResp(), ScmPdu.createResp(), ScmPdu.retResp(0), ScmPdu.statusResp(1), ScmPdu.statusResp(1), ScmPdu.retResp(0), ScmPdu.openResp()),
        )
        val exec = RemoteExec(SvcctlRpc(pipe), FakeTempFiles(null), sleep = {}, random = Random(1))
        exec.connect()
        assertEquals(ExecResultNote.NO_OUTPUT, exec.run("rem").note?.let { ExecResultNote.valueOf(it.name) })
    }

    @Test
    fun `el servidor no es Windows`() {
        val pipe = ScmPipe(listOf(ScmPdu.bindNak()))
        val e = assertThrows<RemoteExecUnavailable> { RemoteExec(SvcctlRpc(pipe), FakeTempFiles(null)).connect() }
        assertEquals(RemoteExecUnavailable.Reason.NOT_WINDOWS, e.reason)
    }

    @Test
    fun `las credenciales no son de administrador`() {
        val pipe = ScmPipe(listOf(ScmPdu.bindAck(), ScmPdu.openResp(ret = SvcctlRpc.ERROR_ACCESS_DENIED)))
        val e = assertThrows<RemoteExecUnavailable> { RemoteExec(SvcctlRpc(pipe), FakeTempFiles(null)).connect() }
        assertEquals(RemoteExecUnavailable.Reason.NOT_ADMIN, e.reason)
    }

    @Test
    fun `un comando vacio o con saltos de linea se rechaza`() {
        val pipe = ScmPipe(listOf(ScmPdu.bindAck(), ScmPdu.openResp()))
        val exec = RemoteExec(SvcctlRpc(pipe), FakeTempFiles(null))
        exec.connect()
        assertThrows<IllegalArgumentException> { exec.run("   ") }
        assertThrows<IllegalArgumentException> { exec.run("a\r\nb") }
    }

    @Test
    fun `datos rotos no tumban el parser`() {
        val random = Random(23)
        repeat(2_000) {
            val data = random.nextBytes(random.nextInt(0, 80))
            val pipe = ScmPipe(listOf(ScmPdu.bindAck(), data))
            try {
                SvcctlRpc(pipe).apply { bind() }.openScManager()
            } catch (_: ProtocolException) {
                // esperado
            } catch (_: com.wgnetaudit.interact.smb.ScmException) {
                // esperado (un código de retorno distinto de 0)
            }
        }
    }
}

/** Espejo de `ExecResult.Note` para comparar sin importar el tipo anidado en los asserts. */
private enum class ExecResultNote { TIMEOUT, NO_OUTPUT, START_FAILED }
