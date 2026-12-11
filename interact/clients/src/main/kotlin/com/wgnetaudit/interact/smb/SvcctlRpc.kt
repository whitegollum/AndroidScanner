// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.smb

import com.wgnetaudit.interact.ProtocolException
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Un error devuelto por el Service Control Manager (código Win32, p. ej. 5 = acceso denegado). */
class ScmException(val code: Int, message: String) : IOException(message)

/** Estado de un servicio (`SERVICE_STATUS`, MS-SCMR §2.2.47): solo lo que necesitamos. */
data class ServiceStatus(val currentState: Int, val win32ExitCode: Int) {
    val stopped: Boolean get() = currentState == STATE_STOPPED

    companion object {
        const val STATE_STOPPED = 1
        const val STATE_START_PENDING = 2
        const val STATE_RUNNING = 4
    }
}

/**
 * DCE/RPC mínimo (C706, MS-RPCE) para la interfaz **svcctl** (Service Control Manager, MS-SCMR) sobre la
 * tubería `\PIPE\svcctl`, con codificación NDR 2.0 little-endian. Igual que [SrvsvcRpc] (D-56), lo hace a mano
 * para no arrastrar `dcerpc` de Rapid7. Permite el modelo *smbexec* (FR-INT-24, D-57): crear un servicio cuyo
 * `binPath` es el propio comando, arrancarlo y borrarlo. Todo lo recibido se trata como hostil.
 *
 * Una instancia mantiene la tubería enlazada y una cuenta de llamadas; no es segura entre hilos.
 */
class SvcctlRpc(private val pipe: RpcPipe) {
    private var callId = 1

    /** Enlaza con la interfaz svcctl. Lanza [ProtocolException] si el servidor no la ofrece (p. ej. Samba). */
    fun bind() {
        val ack = pipe.transact(bindPdu(nextId()))
        checkBindAck(ack)
    }

    /** `ROpenSCManagerW(NULL, NULL, access)` → handle del SCM. */
    fun openScManager(access: Int = SC_MANAGER_ALL_ACCESS): ScmHandle {
        val stub = Le().apply {
            u32(0) // lpMachineName: puntero único nulo (el host ya lo fija el enlace)
            u32(0) // lpDatabaseName: nulo → "ServicesActive"
            u32(access)
        }.toByteArray()
        val r = Reader(call(OPNUM_OPEN_SC_MANAGER, stub))
        val handle = r.handle()
        checkReturn(r.u32())
        return handle
    }

    /** `RCreateServiceW` para el modelo smbexec: servicio de proceso propio, arranque bajo demanda, SYSTEM. */
    fun createService(scm: ScmHandle, name: String, display: String, binPath: String): ScmHandle {
        val stub = Le().apply {
            bytes(scm.bytes)
            ndrString(name) // lpServiceName (ref, en línea)
            u32(0x00020000); ndrString(display) // lpDisplayName (único)
            u32(SERVICE_ALL_ACCESS)
            u32(SERVICE_WIN32_OWN_PROCESS)
            u32(SERVICE_DEMAND_START)
            u32(SERVICE_ERROR_IGNORE)
            ndrString(binPath) // lpBinaryPathName (ref, en línea)
            u32(0) // lpLoadOrderGroup: nulo
            u32(0) // lpdwTagId: nulo
            u32(0) // lpDependencies: nulo
            u32(0) // dwDependSize
            u32(0) // lpServiceStartName: nulo → LocalSystem
            u32(0) // lpPassword: nulo
            u32(0) // dwPwSize
        }.toByteArray()
        val r = Reader(call(OPNUM_CREATE_SERVICE, stub))
        val tagRef = r.u32() // lpdwTagId [in,out]: lo enviamos nulo, el servidor devuelve nulo
        if (tagRef != 0) r.u32()
        val handle = r.handle()
        checkReturn(r.u32())
        return handle
    }

    /**
     * `RStartServiceW(svc, 0, NULL)`. En smbexec el binario es `cmd.exe`, que no es un servicio real: el SCM
     * acaba devolviendo 1053 (no respondió) pero el comando ya corrió. Devuelve el código Win32 sin lanzar,
     * para que quien llama decida; solo [ScmException] para fallos que no son «el comando arrancó».
     */
    fun startService(svc: ScmHandle): Int {
        val stub = Le().apply {
            bytes(svc.bytes)
            u32(0) // argc
            u32(0) // argv: nulo
        }.toByteArray()
        return Reader(call(OPNUM_START_SERVICE, stub)).u32()
    }

    fun queryStatus(svc: ScmHandle): ServiceStatus {
        val r = Reader(call(OPNUM_QUERY_STATUS, Le().apply { bytes(svc.bytes) }.toByteArray()))
        val status = r.serviceStatus()
        checkReturn(r.u32())
        return status
    }

    /** `RControlService(svc, SERVICE_CONTROL_STOP)`. Mejor esfuerzo: puede fallar si el proceso ya terminó. */
    fun stopService(svc: ScmHandle): ServiceStatus {
        val r = Reader(call(OPNUM_CONTROL_SERVICE, Le().apply { bytes(svc.bytes); u32(CONTROL_STOP) }.toByteArray()))
        val status = r.serviceStatus()
        checkReturn(r.u32())
        return status
    }

    fun deleteService(svc: ScmHandle) {
        checkReturn(Reader(call(OPNUM_DELETE_SERVICE, Le().apply { bytes(svc.bytes) }.toByteArray())).u32())
    }

    fun closeHandle(handle: ScmHandle) {
        val r = Reader(call(OPNUM_CLOSE_HANDLE, Le().apply { bytes(handle.bytes) }.toByteArray()))
        r.handle() // handle de salida (puesto a cero)
        checkReturn(r.u32())
    }

    private fun nextId() = callId++

    /** Envía una petición y junta la respuesta (puede venir fragmentada); devuelve el cuerpo (stub). */
    private fun call(opnum: Int, stub: ByteArray): ByteArray = collect(pipe.transact(request(nextId(), opnum, stub)))

    private fun request(callId: Int, opnum: Int, stub: ByteArray): ByteArray {
        val body = Le().apply {
            u32(stub.size); u16(0); u16(opnum)
            bytes(stub)
        }.toByteArray()
        return header(PTYPE_REQUEST, callId, body)
    }

    private fun bindPdu(callId: Int): ByteArray {
        val body = Le().apply {
            u16(MAX_FRAG); u16(MAX_FRAG); u32(0)
            u8(1); u8(0); u16(0) // un contexto
            u16(0); u8(1); u8(0) // id 0, una sintaxis de transferencia
            bytes(SVCCTL); u16(2); u16(0) // svcctl v2.0
            bytes(NDR); u32(2)
        }.toByteArray()
        return header(PTYPE_BIND, callId, body)
    }

    private fun header(ptype: Int, callId: Int, body: ByteArray): ByteArray = Le().apply {
        u8(5); u8(0); u8(ptype); u8(FLAG_FIRST or FLAG_LAST)
        bytes(byteArrayOf(0x10, 0, 0, 0)) // little-endian, ASCII, IEEE
        u16(16 + body.size); u16(0); u32(callId)
        bytes(body)
    }.toByteArray()

    private fun checkBindAck(pdu: ByteArray) {
        val r = Reader(pdu)
        if (r.headerType() != PTYPE_BIND_ACK) throw ProtocolException("El servidor no admite svcctl (¿no es Windows?)")
        r.pos = 16
        r.u16(); r.u16(); r.u32()
        val secondary = r.u16()
        r.skip(secondary)
        r.align(4)
        val results = r.u8()
        r.skip(3)
        if (results < 1 || r.u16() != 0) throw ProtocolException("El servidor no acepta la sintaxis NDR")
    }

    /** Junta el stub de una respuesta que puede venir en varios fragmentos. */
    private fun collect(first: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var pdu = first
        var count = 0
        while (true) {
            val r = Reader(pdu)
            when (r.headerType()) {
                PTYPE_RESPONSE -> Unit
                PTYPE_FAULT -> throw ProtocolException("Error RPC del servidor (svcctl)")
                else -> throw ProtocolException("Respuesta RPC inesperada")
            }
            val flags = pdu[3].toInt() and 0xFF
            val fragLength = r.u16At(8)
            if (fragLength > pdu.size || fragLength < 24) throw ProtocolException("Fragmento RPC truncado")
            if (out.size() + fragLength > MAX_RESPONSE) throw ProtocolException("Respuesta RPC demasiado grande")
            out.write(pdu, 24, fragLength - 24)
            if (flags and FLAG_LAST != 0) return out.toByteArray()
            if (++count > MAX_FRAGMENTS) throw ProtocolException("Demasiados fragmentos RPC")
            pdu = pipe.read()
        }
    }

    private fun checkReturn(code: Int) {
        if (code != 0) throw ScmException(code, "SCM error $code")
    }

    /** Un handle de contexto DCE/RPC de 20 bytes (`SC_RPC_HANDLE`). */
    class ScmHandle(val bytes: ByteArray) {
        init {
            require(bytes.size == HANDLE_SIZE) { "handle de ${bytes.size} bytes" }
        }
    }

    private class Le : ByteArrayOutputStream() {
        fun u8(v: Int) = write(v and 0xFF)
        fun u16(v: Int) { u8(v); u8(v ushr 8) }
        fun u32(v: Int) { u16(v and 0xFFFF); u16(v ushr 16) }
        fun bytes(b: ByteArray) = write(b, 0, b.size)
        /** Cadena NDR conformant+varying, UTF-16LE con terminador, rellenada a 4. */
        fun ndrString(value: String) {
            val chars = value.length + 1
            u32(chars); u32(0); u32(chars)
            bytes((value + "\u0000").toByteArray(Charsets.UTF_16LE))
            while (size() % 4 != 0) u8(0)
        }
    }

    private class Reader(private val buf: ByteArray) {
        var pos = 0
        private val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)

        private fun need(n: Int) {
            if (n < 0 || pos + n > buf.size) throw ProtocolException("Respuesta RPC truncada")
        }

        fun headerType(): Int {
            if (buf.size < 16 || buf[0].toInt() != 5) throw ProtocolException("No es una respuesta DCE/RPC")
            if (buf[4].toInt() and 0x10 == 0) throw ProtocolException("Solo se admite NDR little-endian")
            return buf[2].toInt() and 0xFF
        }

        fun u16At(at: Int): Int {
            if (at + 2 > buf.size) throw ProtocolException("Respuesta RPC truncada")
            return bb.getShort(at).toInt() and 0xFFFF
        }

        fun u8(): Int { need(1); return buf[pos++].toInt() and 0xFF }
        fun u16(): Int { need(2); return (bb.getShort(pos).toInt() and 0xFFFF).also { pos += 2 } }
        fun u32(): Int { need(4); return bb.getInt(pos).also { pos += 4 } }
        fun skip(n: Int) { need(n); pos += n }
        fun align(n: Int) { pos = minOf((pos + n - 1) / n * n, buf.size) }

        fun handle(): ScmHandle { need(HANDLE_SIZE); return ScmHandle(buf.copyOfRange(pos, pos + HANDLE_SIZE)).also { pos += HANDLE_SIZE } }

        fun serviceStatus(): ServiceStatus {
            need(28)
            u32() // dwServiceType
            val state = u32()
            u32() // dwControlsAccepted
            val exit = u32()
            u32(); u32(); u32() // specificExitCode, checkPoint, waitHint
            return ServiceStatus(state, exit)
        }
    }

    companion object {
        private const val PTYPE_REQUEST = 0
        private const val PTYPE_RESPONSE = 2
        private const val PTYPE_FAULT = 3
        private const val PTYPE_BIND = 11
        private const val PTYPE_BIND_ACK = 12
        private const val FLAG_FIRST = 0x01
        private const val FLAG_LAST = 0x02
        private const val MAX_FRAG = 4280
        private const val MAX_RESPONSE = 65_536
        private const val MAX_FRAGMENTS = 64
        private const val HANDLE_SIZE = 20

        private const val OPNUM_CLOSE_HANDLE = 0
        private const val OPNUM_CONTROL_SERVICE = 1
        private const val OPNUM_DELETE_SERVICE = 2
        private const val OPNUM_QUERY_STATUS = 6
        private const val OPNUM_CREATE_SERVICE = 12
        private const val OPNUM_OPEN_SC_MANAGER = 15
        private const val OPNUM_START_SERVICE = 19

        const val SC_MANAGER_ALL_ACCESS = 0xF003F
        private const val SERVICE_ALL_ACCESS = 0xF01FF
        private const val SERVICE_WIN32_OWN_PROCESS = 0x10
        private const val SERVICE_DEMAND_START = 0x3
        private const val SERVICE_ERROR_IGNORE = 0x0
        private const val CONTROL_STOP = 0x1

        const val ERROR_ACCESS_DENIED = 5
        const val ERROR_SERVICE_REQUEST_TIMEOUT = 1053
        const val ERROR_SERVICE_ALREADY_RUNNING = 1056
        const val ERROR_SERVICE_EXISTS = 1073

        /** svcctl 367abb81-9844-35f1-ad32-98f038001003 v2.0. */
        private val SVCCTL = uuid("367abb81-9844-35f1-ad32-98f038001003")
        /** NDR 8a885d04-1ceb-11c9-9fe8-08002b104860 v2. */
        private val NDR = uuid("8a885d04-1ceb-11c9-9fe8-08002b104860")

        private fun uuid(text: String): ByteArray {
            val hex = text.replace("-", "")
            val b = ByteArray(16) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
            return byteArrayOf(b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]) + b.copyOfRange(8, 16)
        }
    }
}
