// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.smb

import com.hierynomus.msdtyp.AccessMask
import com.hierynomus.mserref.NtStatus
import com.hierynomus.mssmb2.SMB2CreateDisposition
import com.hierynomus.mssmb2.SMB2ImpersonationLevel
import com.hierynomus.mssmb2.SMB2ShareAccess
import com.hierynomus.mssmb2.SMBApiException
import com.hierynomus.security.bc.BCSecurityProvider
import com.hierynomus.smbj.SMBClient
import com.hierynomus.smbj.SmbConfig
import com.hierynomus.smbj.auth.AuthenticationContext
import com.hierynomus.smbj.auth.NtlmAuthenticator
import com.hierynomus.smbj.common.SMBRuntimeException
import com.hierynomus.smbj.connection.Connection
import com.hierynomus.smbj.session.Session
import com.hierynomus.smbj.share.DiskShare
import com.hierynomus.smbj.share.NamedPipe
import com.hierynomus.smbj.share.PipeShare
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.Targets
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.util.EnumSet
import java.util.concurrent.TimeUnit

/**
 * Ejecución remota de administración sobre smbj (FR-INT-24, D-57): mantiene la conexión SMB, la tubería
 * `\PIPE\svcctl` y el recurso `C$`, y delega la lógica *smbexec* en [RemoteExec]. Mantiene el pegamento de smbj
 * dentro de `:interact:clients`, igual que [SmbBrowser]. Una instancia es una sesión; no es segura entre hilos.
 */
class SmbRemoteExec(
    private val host: Ipv4Address,
    private val port: Int = SmbBrowser.PORT,
    private val timeoutMs: Int = 10_000,
) : Closeable {
    private var client: SMBClient? = null
    private var connection: Connection? = null
    private var session: Session? = null
    private var ipc: PipeShare? = null
    private var pipe: NamedPipe? = null
    private var cShare: DiskShare? = null
    private var exec: RemoteExec? = null

    init {
        Targets.requireAuditable(host)
    }

    /** Autentica, abre svcctl y `C$`, y comprueba que es Windows y hay permiso de administrador. */
    fun connect(user: String, password: String, domain: String): SmbServerInfo {
        close()
        val config = SmbConfig.builder()
            .withSecurityProvider(BCSecurityProvider())
            .withAuthenticators(NtlmAuthenticator.Factory())
            .withDfsEnabled(false)
            .withTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .withSoTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .build()
        val c = SMBClient(config).also { client = it }
        val conn = c.connect(host.toString(), port).also { connection = it }
        val auth = AuthenticationContext(user, password.toCharArray(), domain.ifBlank { null })
        val s = try {
            conn.authenticate(auth)
        } catch (e: SMBApiException) {
            throw SmbBrowser.authError(e)
        }.also { session = it }

        return smb {
            val ipcShare = s.connectShare("IPC$") as? PipeShare ?: throw ProtocolException("IPC$ no es una tubería")
            ipc = ipcShare
            val svcctl = ipcShare.open(
                "svcctl",
                SMB2ImpersonationLevel.Impersonation,
                EnumSet.of(AccessMask.FILE_READ_DATA, AccessMask.FILE_WRITE_DATA),
                null,
                EnumSet.of(SMB2ShareAccess.FILE_SHARE_READ, SMB2ShareAccess.FILE_SHARE_WRITE),
                SMB2CreateDisposition.FILE_OPEN,
                null,
            )
            pipe = svcctl
            // Abrir C$ ya exige administrador: un acceso denegado aquí significa que las credenciales no bastan.
            val disk = try {
                s.connectShare("C$") as? DiskShare ?: throw ProtocolException("C$ no es un recurso de disco")
            } catch (e: SMBApiException) {
                if (e.status == NtStatus.STATUS_ACCESS_DENIED) throw RemoteExecUnavailable(RemoteExecUnavailable.Reason.NOT_ADMIN)
                throw e
            }
            cShare = disk

            val executor = RemoteExec(SvcctlRpc(PipeRpc(svcctl)), DiskFiles(disk)).also { exec = it }
            executor.connect()

            val ctx = conn.connectionContext
            SmbServerInfo(
                dialect = SmbBrowser.dialectName(ctx.negotiatedProtocol.dialect),
                signingRequired = ctx.isServerRequiresSigning,
                encrypted = false,
                serverName = ctx.netBiosName?.takeIf { it.isNotBlank() } ?: ctx.serverName?.takeIf { it.isNotBlank() && it != host.toString() },
            )
        }
    }

    fun run(command: String): ExecResult = smb { (exec ?: throw IOException("Sin sesión")).run(command) }

    override fun close() {
        runCatching { exec?.close() }
        runCatching { pipe?.close() }
        runCatching { ipc?.close() }
        runCatching { cShare?.close() }
        runCatching { session?.close() }
        runCatching { connection?.close(true) }
        runCatching { client?.close() }
        exec = null; pipe = null; ipc = null; cShare = null; session = null; connection = null; client = null
    }

    /** Traduce las excepciones no comprobadas de smbj a IOException; deja pasar las nuestras. */
    private inline fun <T> smb(block: () -> T): T = try {
        block()
    } catch (e: RemoteExecUnavailable) {
        throw e
    } catch (e: IOException) {
        throw e // ProtocolException, ScmException, SmbAuthException…
    } catch (e: SMBApiException) {
        throw IOException("SMB: ${e.status ?: e.statusCode}", e)
    } catch (e: SMBRuntimeException) {
        throw IOException(e.message ?: "Error SMB", e)
    }

    /** Traduce la tubería smbj a [RpcPipe]. */
    private class PipeRpc(private val pipe: NamedPipe) : RpcPipe {
        override fun transact(request: ByteArray): ByteArray = pipe.transact(request)
        override fun read(): ByteArray {
            val buf = ByteArray(BUFFER)
            val n = pipe.read(buf)
            if (n <= 0) throw ProtocolException("Respuesta RPC truncada")
            return buf.copyOf(n)
        }
    }

    /** Lee y borra el fichero de salida en `C$\Windows\Temp`. */
    private class DiskFiles(private val disk: DiskShare) : RemoteFiles {
        override fun readTemp(name: String, max: Int): ByteArray? = try {
            disk.openFile(
                "Windows\\Temp\\$name",
                EnumSet.of(AccessMask.GENERIC_READ),
                null,
                EnumSet.of(SMB2ShareAccess.FILE_SHARE_READ, SMB2ShareAccess.FILE_SHARE_WRITE),
                SMB2CreateDisposition.FILE_OPEN,
                null,
            ).use { file ->
                val out = ByteArrayOutputStream()
                file.inputStream.use { input ->
                    val buf = ByteArray(BUFFER)
                    while (out.size() < max) {
                        val n = input.read(buf, 0, minOf(buf.size, max - out.size()))
                        if (n < 0) break
                        out.write(buf, 0, n)
                    }
                }
                out.toByteArray()
            }
        } catch (e: SMBApiException) {
            if (e.status == NtStatus.STATUS_OBJECT_NAME_NOT_FOUND || e.status == NtStatus.STATUS_OBJECT_PATH_NOT_FOUND) null else throw IOException(e)
        }

        override fun deleteTemp(name: String) {
            runCatching { disk.rm("Windows\\Temp\\$name") }
        }
    }

    private companion object {
        const val BUFFER = 65_536
    }
}
