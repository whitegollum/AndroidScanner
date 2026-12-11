// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.smb

import com.wgnetaudit.interact.Targets
import kotlin.random.Random

/** Resultado de ejecutar un comando (FR-INT-24). */
data class ExecResult(
    val command: String,
    val serviceName: String,
    /** Salida (stdout+stderr) decodificada como texto; recortada a [RemoteExec.MAX_OUTPUT] bytes. */
    val output: String,
    /** Código de salida del comando (`SERVICE_STATUS.dwWin32ExitCode`), nulo si no se pudo saber. */
    val exitCode: Int?,
    /** Aviso para la UI: el comando no terminó a tiempo, no se pudo arrancar, etc. Nulo si fue normal. */
    val note: Note? = null,
) {
    enum class Note { TIMEOUT, NO_OUTPUT, START_FAILED }
}

/** El servidor no admite ejecución remota o las credenciales no son de administrador (FR-INT-24 §2). */
class RemoteExecUnavailable(val reason: Reason) : Exception(reason.name) {
    enum class Reason { NOT_WINDOWS, NOT_ADMIN }
}

/** Lectura y borrado del fichero de salida en `C$` (lo implementa el módulo de app con smbj). */
interface RemoteFiles {
    /** Lee el fichero `Windows\Temp\<nombre>` de `C$`, hasta [max] bytes; nulo si no existe todavía. */
    fun readTemp(name: String, max: Int): ByteArray?

    /** Borra `Windows\Temp\<nombre>` de `C$`. Mejor esfuerzo. */
    fun deleteTemp(name: String)
}

/**
 * Ejecución remota de administración por el modelo *smbexec* (FR-INT-24, D-57): por cada comando crea un
 * servicio cuyo `binPath` es el propio comando con la salida redirigida a `C$\Windows\Temp`, lo arranca (corre
 * como SYSTEM), espera a que termine, lee la salida y **borra siempre el servicio y el fichero**. No sube ningún
 * ejecutable al destino. No es seguro entre hilos.
 *
 * [sleep] y [now] se inyectan para los tests. El sondeo no bloquea el hilo principal: se usa desde un dispatcher
 * de I/O en el ViewModel.
 */
class RemoteExec(
    private val rpc: SvcctlRpc,
    private val files: RemoteFiles,
    private val timeoutMs: Long = 20_000,
    private val now: () -> Long = System::currentTimeMillis,
    private val sleep: (Long) -> Unit = { Thread.sleep(it) },
    private val random: Random = Random.Default,
) {
    private var scm: SvcctlRpc.ScmHandle? = null

    /**
     * Enlaza con el SCM y comprueba que hay permiso de administrador. Lanza [RemoteExecUnavailable] si el
     * servidor no es Windows (sin svcctl) o las credenciales no son de admin.
     */
    fun connect() {
        try {
            rpc.bind()
        } catch (e: com.wgnetaudit.interact.ProtocolException) {
            throw RemoteExecUnavailable(RemoteExecUnavailable.Reason.NOT_WINDOWS)
        }
        scm = try {
            rpc.openScManager()
        } catch (e: ScmException) {
            if (e.code == SvcctlRpc.ERROR_ACCESS_DENIED) throw RemoteExecUnavailable(RemoteExecUnavailable.Reason.NOT_ADMIN)
            throw e
        }
    }

    /** Ejecuta un comando y devuelve su salida. Crea, arranca y **borra siempre** el servicio temporal. */
    fun run(command: String): ExecResult {
        val trimmed = command.trim()
        require(trimmed.isNotEmpty()) { "El comando está vacío" }
        Targets.requireSingleLine(trimmed, "El comando")
        val scm = this.scm ?: error("No conectado")

        val suffix = "%08x".format(random.nextInt())
        val serviceName = "WGnetAuditExec_${suffix.take(4)}"
        val outName = "wgna_$suffix.txt"
        val outPath = "$TEMP_DIR\\$outName"
        val binPath = "%COMSPEC% /Q /c $trimmed > $outPath 2>&1"
        require(binPath.length <= MAX_BINPATH) { "El comando es demasiado largo" }

        var service: SvcctlRpc.ScmHandle? = null
        try {
            service = try {
                rpc.createService(scm, serviceName, serviceName, binPath)
            } catch (e: ScmException) {
                if (e.code == SvcctlRpc.ERROR_ACCESS_DENIED) throw RemoteExecUnavailable(RemoteExecUnavailable.Reason.NOT_ADMIN)
                throw e
            }
            val startCode = rpc.startService(service)
            val started = startCode == 0 || startCode == SvcctlRpc.ERROR_SERVICE_REQUEST_TIMEOUT ||
                startCode == SvcctlRpc.ERROR_SERVICE_ALREADY_RUNNING
            val status = waitForStop(service)
            val output = readOutput(outName)
            val note = when {
                !started -> ExecResult.Note.START_FAILED
                status == null -> ExecResult.Note.TIMEOUT
                output == null -> ExecResult.Note.NO_OUTPUT
                else -> null
            }
            return ExecResult(trimmed, serviceName, output.orEmpty(), status?.win32ExitCode, note)
        } finally {
            service?.let { cleanup(it) }
            runCatching { files.deleteTemp(outName) }
        }
    }

    /** Cierra el SCM. La sesión de smbj la cierra quien creó esta instancia. */
    fun close() {
        scm?.let { runCatching { rpc.closeHandle(it) } }
        scm = null
    }

    /** Sondea el estado hasta que el servicio para (el comando terminó) o se agota el tiempo. */
    private fun waitForStop(service: SvcctlRpc.ScmHandle): ServiceStatus? {
        val deadline = now() + timeoutMs
        var last: ServiceStatus? = null
        while (now() < deadline) {
            last = runCatching { rpc.queryStatus(service) }.getOrNull()
            if (last != null && last.stopped) return last
            sleep(POLL_MS)
        }
        return last?.takeIf { it.stopped }
    }

    private fun readOutput(name: String): String? {
        val bytes = files.readTemp(name, MAX_OUTPUT) ?: return null
        return String(bytes, Charsets.UTF_8)
    }

    private fun cleanup(service: SvcctlRpc.ScmHandle) {
        runCatching { rpc.stopService(service) }
        runCatching { rpc.deleteService(service) }
        runCatching { rpc.closeHandle(service) }
    }

    companion object {
        const val MAX_OUTPUT = 1_048_576
        private const val POLL_MS = 500L
        private const val MAX_BINPATH = 8_000
        private const val TEMP_DIR = "C:\\Windows\\Temp"
    }
}
