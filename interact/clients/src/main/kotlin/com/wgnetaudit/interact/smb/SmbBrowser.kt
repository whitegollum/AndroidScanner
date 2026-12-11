// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.smb

import com.hierynomus.msdtyp.AccessMask
import com.hierynomus.mserref.NtStatus
import com.hierynomus.msfscc.FileAttributes
import com.hierynomus.mssmb2.SMB2CreateDisposition
import com.hierynomus.mssmb2.SMB2Dialect
import com.hierynomus.mssmb2.SMB2ImpersonationLevel
import com.hierynomus.mssmb2.SMB2ShareAccess
import com.hierynomus.mssmb2.SMBApiException
import com.hierynomus.protocol.commons.EnumWithValue
import com.hierynomus.security.bc.BCSecurityProvider
import com.hierynomus.smbj.SMBClient
import com.hierynomus.smbj.SmbConfig
import com.hierynomus.smbj.auth.AuthenticationContext
import com.hierynomus.smbj.auth.NtlmAuthenticator
import com.hierynomus.smbj.common.SMBRuntimeException
import com.hierynomus.smbj.connection.Connection
import com.hierynomus.smbj.session.Session
import com.hierynomus.smbj.share.DiskShare
import com.hierynomus.smbj.share.PipeShare
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.Targets
import java.io.Closeable
import java.io.IOException
import java.io.OutputStream
import java.util.EnumSet
import java.util.concurrent.TimeUnit

/** Credenciales de una sola sesión (FR-INT-06): usuario o invitado elegido por el usuario. */
sealed interface SmbCredentials {
    data object Guest : SmbCredentials

    data class User(val user: String, val password: String, val domain: String = "") : SmbCredentials {
        override fun toString() = "User($user)"
    }
}

/** Por qué no se pudo entrar; la app no reintenta (§1.4). */
class SmbAuthException(val reason: Reason) : IOException("SMB: $reason") {
    enum class Reason { WRONG_CREDENTIALS, ACCOUNT_DISABLED, PASSWORD_EXPIRED, ACCESS_DENIED }
}

/** El recurso o la ruta no existen o no se tiene permiso. */
class SmbAccessException(val denied: Boolean, message: String) : IOException(message)

data class SmbServerInfo(val dialect: String, val signingRequired: Boolean, val encrypted: Boolean, val serverName: String?)

data class SmbEntry(val name: String, val directory: Boolean, val size: Long, val modifiedMillis: Long?, val hidden: Boolean)

/**
 * Cliente SMB 2/3 de solo lectura (FR-INT-23, D-56) sobre smbj: recursos, listado de carpetas y lectura de
 * ficheros. No hay ninguna operación de escritura. Una instancia es una sesión; no es segura entre hilos.
 */
class SmbBrowser(
    private val host: Ipv4Address,
    private val port: Int = PORT,
    private val timeoutMs: Int = 8_000,
) : Closeable {
    private var client: SMBClient? = null
    private var connection: Connection? = null
    private var session: Session? = null
    private val shares = HashMap<String, DiskShare>()

    init {
        Targets.requireAuditable(host)
    }

    fun connect(credentials: SmbCredentials): SmbServerInfo = smb {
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
        val auth = when (credentials) {
            SmbCredentials.Guest -> AuthenticationContext.guest()
            is SmbCredentials.User -> AuthenticationContext(credentials.user, credentials.password.toCharArray(), credentials.domain.ifBlank { null })
        }
        session = try {
            conn.authenticate(auth)
        } catch (e: SMBApiException) {
            throw authError(e)
        }
        val ctx = conn.connectionContext
        SmbServerInfo(
            dialect = dialectName(ctx.negotiatedProtocol.dialect),
            signingRequired = ctx.isServerRequiresSigning,
            encrypted = runCatching { session?.shouldEncryptData() == true }.getOrDefault(false),
            serverName = ctx.netBiosName?.takeIf { it.isNotBlank() } ?: ctx.serverName?.takeIf { it.isNotBlank() && it != host.toString() },
        )
    }

    /** Recursos del servidor con `NetrShareEnum` (MS-SRVS). */
    fun shares(): List<SmbShare> = smb {
        val s = session ?: throw IOException("Sin sesión")
        val ipc = s.connectShare("IPC$") as? PipeShare ?: throw ProtocolException("IPC$ no es una tubería")
        ipc.use { share ->
            share.open(
                "srvsvc",
                SMB2ImpersonationLevel.Impersonation,
                EnumSet.of(AccessMask.FILE_READ_DATA, AccessMask.FILE_WRITE_DATA),
                null,
                EnumSet.of(SMB2ShareAccess.FILE_SHARE_READ, SMB2ShareAccess.FILE_SHARE_WRITE),
                SMB2CreateDisposition.FILE_OPEN,
                null,
            ).use { pipe ->
                SrvsvcRpc.enumerateShares(
                    object : RpcPipe {
                        override fun transact(request: ByteArray): ByteArray = pipe.transact(request)
                        override fun read(): ByteArray {
                            val buf = ByteArray(READ_BUFFER)
                            val n = pipe.read(buf)
                            if (n <= 0) throw ProtocolException("Respuesta RPC truncada")
                            return buf.copyOf(n)
                        }
                    },
                    "\\\\$host",
                ).sortedWith(compareBy({ it.type != SmbShare.Type.DISK }, { it.hidden }, { it.name.lowercase() }))
            }
        }
    }

    /** Contenido de una carpeta, carpetas primero; [path] relativo al recurso, con `/` o `\`. */
    fun list(share: String, path: String): List<SmbEntry> = smb {
        val disk = disk(share)
        disk.list(smbPath(path)).asSequence()
            .filter { it.fileName != "." && it.fileName != ".." }
            .take(MAX_ENTRIES)
            .map { info ->
                val attributes = info.fileAttributes
                SmbEntry(
                    name = info.fileName,
                    directory = EnumWithValue.EnumUtils.isSet(attributes, FileAttributes.FILE_ATTRIBUTE_DIRECTORY),
                    size = info.endOfFile,
                    modifiedMillis = info.lastWriteTime?.toEpochMillis(),
                    hidden = EnumWithValue.EnumUtils.isSet(attributes, FileAttributes.FILE_ATTRIBUTE_HIDDEN),
                )
            }
            .sortedWith(compareBy({ !it.directory }, { it.name.lowercase() }))
            .toList()
    }

    /** Copia el fichero a [out]; [max] limita los bytes leídos (vista previa). Devuelve los bytes copiados. */
    fun read(share: String, path: String, out: OutputStream, max: Long = Long.MAX_VALUE, onProgress: (Long) -> Unit = {}): Long = smb {
        disk(share).openFile(
            smbPath(path),
            EnumSet.of(AccessMask.GENERIC_READ),
            null,
            EnumSet.of(SMB2ShareAccess.FILE_SHARE_READ, SMB2ShareAccess.FILE_SHARE_WRITE),
            SMB2CreateDisposition.FILE_OPEN,
            null,
        ).use { file ->
            file.inputStream.use { input ->
                val buf = ByteArray(READ_BUFFER)
                var total = 0L
                while (total < max) {
                    val n = input.read(buf, 0, minOf(buf.size.toLong(), max - total).toInt())
                    if (n < 0) break
                    out.write(buf, 0, n)
                    total += n
                    onProgress(total)
                }
                total
            }
        }
    }

    private fun disk(name: String): DiskShare = shares.getOrPut(name) {
        val s = session ?: throw IOException("Sin sesión")
        Targets.requireSingleLine(name, "El recurso")
        s.connectShare(name) as? DiskShare ?: throw SmbAccessException(denied = false, "$name no es un recurso de disco")
    }

    override fun close() {
        shares.values.forEach { runCatching { it.close() } }
        shares.clear()
        runCatching { session?.close() }
        runCatching { connection?.close(true) }
        runCatching { client?.close() }
        session = null
        connection = null
        client = null
    }

    /** Traduce las excepciones de smbj (no comprobadas) a IOException para la pantalla. */
    private inline fun <T> smb(block: () -> T): T = try {
        block()
    } catch (e: SmbAuthException) {
        throw e
    } catch (e: SMBApiException) {
        throw when (e.status) {
            NtStatus.STATUS_ACCESS_DENIED -> SmbAccessException(denied = true, "Acceso denegado")
            NtStatus.STATUS_BAD_NETWORK_NAME, NtStatus.STATUS_OBJECT_NAME_NOT_FOUND, NtStatus.STATUS_OBJECT_PATH_NOT_FOUND ->
                SmbAccessException(denied = false, "No existe")
            else -> IOException("SMB: ${e.status ?: e.statusCode}", e)
        }
    } catch (e: SMBRuntimeException) {
        throw IOException(e.message ?: "Error SMB", e)
    }

    companion object {
        const val PORT = 445
        const val MAX_ENTRIES = 2_000
        private const val READ_BUFFER = 65_536

        /** `a/b` o `\a\b` → `a\b` (smbj usa `\` y rutas relativas al recurso). Rechaza `..`. */
        fun smbPath(path: String): String {
            val parts = path.replace('/', '\\').split('\\').filter { it.isNotEmpty() && it != "." }
            require(parts.none { it == ".." }) { "Ruta no válida: $path" }
            parts.forEach { Targets.requireSingleLine(it, "La ruta") }
            return parts.joinToString("\\")
        }

        fun dialectName(d: SMB2Dialect?): String = when (d) {
            SMB2Dialect.SMB_2_0_2 -> "SMB 2.0.2"
            SMB2Dialect.SMB_2_1 -> "SMB 2.1"
            SMB2Dialect.SMB_3_0 -> "SMB 3.0"
            SMB2Dialect.SMB_3_0_2 -> "SMB 3.0.2"
            SMB2Dialect.SMB_3_1_1 -> "SMB 3.1.1"
            else -> d?.name ?: "?"
        }

        internal fun authError(e: SMBApiException): SmbAuthException = SmbAuthException(
            when (e.status) {
                NtStatus.STATUS_ACCOUNT_DISABLED -> SmbAuthException.Reason.ACCOUNT_DISABLED
                NtStatus.STATUS_PASSWORD_EXPIRED -> SmbAuthException.Reason.PASSWORD_EXPIRED
                NtStatus.STATUS_ACCESS_DENIED -> SmbAuthException.Reason.ACCESS_DENIED
                else -> SmbAuthException.Reason.WRONG_CREDENTIALS
            },
        )
    }
}
