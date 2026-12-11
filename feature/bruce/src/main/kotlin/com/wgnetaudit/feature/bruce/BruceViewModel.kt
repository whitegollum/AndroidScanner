// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.bruce

import android.content.Context
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.device.usbserial.SerialConfig
import com.wgnetaudit.device.usbserial.SerialConnection
import com.wgnetaudit.device.usbserial.UsbDeviceGoneException
import com.wgnetaudit.device.usbserial.UsbPermissionDeniedException
import com.wgnetaudit.device.usbserial.UsbSerialDevice
import com.wgnetaudit.device.usbserial.UsbSerialPorts
import com.wgnetaudit.interact.bruce.BruceCatalog
import com.wgnetaudit.interact.bruce.BruceEncoder
import com.wgnetaudit.interact.bruce.BruceLineSplitter
import com.wgnetaudit.interact.bruce.BruceSettings
import com.wgnetaudit.interact.bruce.BruceSettingsStore
import com.wgnetaudit.interact.bruce.CrashDetector
import com.wgnetaudit.interact.bruce.DiagnosticFinding
import com.wgnetaudit.interact.bruce.FindingKind
import com.wgnetaudit.interact.bruce.InputHistory
import com.wgnetaudit.interact.bruce.MirrorStats
import com.wgnetaudit.interact.bruce.SerialTrace
import com.wgnetaudit.interact.bruce.TraceDirection
import com.wgnetaudit.interact.bruce.TraceEntry
import com.wgnetaudit.interact.bruce.TraceExport
import com.wgnetaudit.interact.bruce.LineEnding
import com.wgnetaudit.interact.bruce.MirrorCommands
import com.wgnetaudit.interact.bruce.MirrorDemux
import com.wgnetaudit.interact.bruce.MirrorDumpCollector
import com.wgnetaudit.interact.bruce.MirrorOp
import com.wgnetaudit.interact.bruce.MirrorScene
import com.wgnetaudit.interact.bruce.NavKey
import com.wgnetaudit.interact.bruce.ScreenInfo
import com.wgnetaudit.interact.bruce.SessionExport
import com.wgnetaudit.interact.bruce.SessionInfo
import com.wgnetaudit.interact.bruce.UserCommand
import com.wgnetaudit.interact.bruce.UserCommandProblem
import com.wgnetaudit.interact.bruce.UserCommands
import com.wgnetaudit.interact.shell.AnsiStripper
import com.wgnetaudit.interact.shell.TerminalBuffer
import com.wgnetaudit.interact.shell.Utf8Chunks
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import javax.inject.Inject

/** Fases de la conexión con el dispositivo Bruce (SPEC-002 §6.1). */
enum class BrucePhase { IDLE, PERMISSION, CONNECTING, CONNECTED }

enum class ExportStatus { DONE, FAILED }

/** Modos de la consola, que se alternan desde el título (SPEC-002 §6). */
enum class BruceMode { TERMINAL, MIRROR, UI }

/** Réplica de la pantalla del dispositivo (MB-3). */
data class MirrorState(
    val info: ScreenInfo? = null,
    val ops: List<MirrorOp> = emptyList(),
    /** Se pidió al dispositivo que envíe sus cambios de pantalla. */
    val streaming: Boolean = false,
    /** Se cambia en cada actualización, para redibujar. */
    val version: Long = 0,
    /** Pausada tras un fallo o reinicio del dispositivo: no se vuelve a pedir nada hasta que el usuario lo diga. */
    val held: Boolean = false,
)

data class BruceState(
    val hostSupported: Boolean = true,
    val devices: List<UsbSerialDevice> = emptyList(),
    val phase: BrucePhase = BrucePhase.IDLE,
    /** Dispositivo en uso (pidiendo permiso, conectando o conectado). */
    val device: UsbSerialDevice? = null,
    val output: String = "",
    val error: Throwable? = null,
    val settings: BruceSettings = BruceSettings(),
    /** Pendiente de que el usuario confirme que el hardware es suyo (§6.2). */
    val consentFor: UsbSerialDevice? = null,
    /** VID:PID del dispositivo que se desenchufó en mitad de la sesión: se reconecta al volver. */
    val reconnectTarget: String? = null,
    /** Búsqueda abierta en la salida; nula si está cerrada. */
    val query: String? = null,
    val export: ExportStatus? = null,
    val mode: BruceMode = BruceMode.TERMINAL,
    val mirror: MirrorState = MirrorState(),
    /** Contadores de la conexión y de la réplica (diagnóstico). */
    val stats: MirrorStats = MirrorStats(),
    /** Pánicos, reinicios y otros mensajes de fallo del ESP32 vistos en la salida. Se detectan siempre. */
    val findings: List<DiagnosticFinding> = emptyList(),
    /** Entradas del registro de diagnóstico (solo con el ajuste activo). */
    val traceSize: Int = 0,
)

/** Escribe el registro exportado en el documento que eligió el usuario. */
fun interface DocumentWriter {
    suspend fun write(uri: Uri, text: String)
}

private fun appVersion(context: Context): String =
    runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull().orEmpty()

private class ContentResolverWriter(private val context: Context) : DocumentWriter {
    override suspend fun write(uri: Uri, text: String) = withContext(Dispatchers.IO) {
        val out = context.contentResolver.openOutputStream(uri) ?: throw IOException("No se puede escribir el fichero")
        out.use { it.write(text.toByteArray(Charsets.UTF_8)) }
    }
}

/**
 * Consola serie de Bruce (SPEC-002). MB-0: detectar, pedir permiso, conectar, terminal de texto. MB-1: líneas,
 * eco y paleta. MB-2: ajustes guardados, consentimiento, reconexión, autoconexión, exportación, búsqueda,
 * historial y comandos propios. La app solo transporta lo que el usuario escribe o elige.
 */
@HiltViewModel
class BruceViewModel internal constructor(
    private val ports: UsbSerialPorts,
    private val store: BruceSettingsStore,
    /** Los envíos salen de uno en uno y en orden: el dispatcher no debe ejecutar dos a la vez. */
    private val writer: CoroutineDispatcher,
    private val documents: DocumentWriter,
    private val appVersion: String,
    private val clock: () -> Long = System::currentTimeMillis,
) : ViewModel() {

    @OptIn(ExperimentalCoroutinesApi::class)
    @Inject
    constructor(ports: UsbSerialPorts, store: BruceSettingsStore, @ApplicationContext context: Context) : this(
        ports,
        store,
        Dispatchers.IO.limitedParallelism(1),
        ContentResolverWriter(context),
        appVersion(context),
    )

    private val _state = MutableStateFlow(BruceState(hostSupported = ports.hostSupported))
    val state: StateFlow<BruceState> = _state

    /** Catálogo de la paleta (D-B03). */
    val catalog: BruceCatalog = BruceCatalog.DEFAULT

    private val lock = Any()
    private var bufferLines = BruceSettings.DEFAULT_MAX_LINES
    private var buffer = TerminalBuffer(bufferLines)
    private var splitter = BruceLineSplitter()
    private val history = InputHistory()
    private var demux = MirrorDemux()
    private var dump = MirrorDumpCollector()
    private val scene = MirrorScene()
    /** Volcados pedidos por la réplica: su texto hexadecimal no se muestra en el terminal. */
    private var mirrorDumps = 0
    private val trace = SerialTrace()
    /** 0xAA rechazados por los separadores de conexiones anteriores. */
    private var rejectedBase = 0L
    private var mirrorStartJob: Job? = null
    @Volatile private var connection: SerialConnection? = null
    private var session: Job? = null
    private var settingsLoaded = false
    /** Último dispositivo conectado; da la cabecera del registro exportado aunque ya se haya desconectado. */
    private var sessionDevice: UsbSerialDevice? = null

    init {
        viewModelScope.launch {
            store.settings.collect { settings ->
                applySettings(settings)
                if (!settingsLoaded) {
                    settingsLoaded = true
                    maybeAutoConnect(_state.value.devices)
                }
            }
        }
        viewModelScope.launch {
            // Si el dispositivo en uso desaparece, es la lectura la que lo detecta y cierra la sesión.
            ports.devices().collect { list ->
                val before = _state.value.devices
                _state.update { it.copy(devices = list) }
                maybeAutoConnect(list.filter { d -> before.none { it.name == d.name } })
            }
        }
    }

    fun connect(device: UsbSerialDevice) {
        val s = _state.value
        if (s.phase != BrucePhase.IDLE || !device.supported) return
        if (!s.settings.consentAccepted) {
            _state.update { it.copy(consentFor = device) }
            return
        }
        val reconnecting = s.reconnectTarget == device.vidPid
        _state.update { it.copy(phase = BrucePhase.PERMISSION, device = device, error = null, consentFor = null) }
        event("connecting to ${device.vidPid} (${device.name})" + if (reconnecting) " after unexpected loss" else "")
        session = viewModelScope.launch {
            val opened = try {
                if (!ports.hasPermission(device) && !ports.requestPermission(device)) throw UsbPermissionDeniedException()
                _state.update { it.copy(phase = BrucePhase.CONNECTING) }
                ports.open(device, SerialConfig(baudRate = _state.value.settings.baudRate))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                event("connection failed: ${e.javaClass.simpleName} ${e.message.orEmpty()}")
                _state.update { it.copy(phase = BrucePhase.IDLE, device = null, error = e) }
                return@launch
            }
            synchronized(lock) {
                splitter = BruceLineSplitter()
                rejectedBase += demux.rejectedHeaders
                demux = MirrorDemux()
                dump = MirrorDumpCollector()
                mirrorDumps = 0
            }
            connection = opened
            sessionDevice = device
            event("connected, baud ${_state.value.settings.baudRate}, mode ${_state.value.mode}")
            _state.update { it.copy(phase = BrucePhase.CONNECTED, reconnectTarget = null, stats = it.stats.copy(connectedAtMs = clock())) }
            // Tras un corte inesperado, con diagnóstico activo: versión y tiempo encendido delatan un reinicio.
            if (reconnecting && _state.value.settings.diagnostics) {
                sendInternal("info")
                sendInternal("uptime")
            }
            if (_state.value.mode == BruceMode.MIRROR) {
                if (_state.value.mirror.held) event("mirror not started: held after a device failure") else startMirror()
            }
            val utf8 = Utf8Chunks()
            val ansi = AnsiStripper()
            var failure: Throwable? = null
            try {
                opened.incoming.collect { bytes ->
                    traceBytes(TraceDirection.RX, bytes)
                    // Los paquetes de la réplica comparten el puerto con el texto de la CLI.
                    val split = synchronized(lock) { demux.feed(bytes) }
                    val rejected = synchronized(lock) { rejectedBase + demux.rejectedHeaders }
                    _state.update {
                        it.copy(stats = it.stats.copy(packets = it.stats.packets + split.ops.size, rejectedHeaders = rejected, textBytes = it.stats.textBytes + split.text.size))
                    }
                    if (split.ops.isNotEmpty()) applyMirror(split.ops)
                    received(ansi.feed(utf8.decode(split.text)))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failure = e
            } finally {
                mirrorStartJob?.cancel()
                runCatching { opened.close() }
                flushPending()
                if (connection === opened) connection = null
                // Desenchufado en mitad de la sesión: se recuerda para reconectar al volver a enchufarlo.
                val lost = if (failure is UsbDeviceGoneException) device.vidPid else null
                failure?.let { event("connection lost: ${it.javaClass.simpleName} ${it.message.orEmpty()}") } ?: event("connection closed")
                // Corte inesperado con la réplica activa: probablemente un reinicio del dispositivo. Se pausa para
                // que la reconexión automática no vuelva a enviar lo que lo tumbó y entre en bucle.
                val hold = lost != null && _state.value.mode == BruceMode.MIRROR
                if (hold) event("mirror held after unexpected loss")
                _state.update {
                    val stats = if (failure != null) it.stats.copy(disconnects = it.stats.disconnects + 1, lastDisconnectMs = clock()) else it.stats
                    val mirror = it.mirror.copy(streaming = false, held = it.mirror.held || hold)
                    it.copy(phase = BrucePhase.IDLE, device = null, error = failure, reconnectTarget = lost, mirror = mirror, stats = stats)
                }
            }
        }
    }

    /** El usuario confirma que el hardware es suyo; se recuerda y se conecta. */
    fun acceptConsent() {
        val device = _state.value.consentFor ?: return
        _state.update { it.copy(consentFor = null, settings = it.settings.copy(consentAccepted = true)) }
        viewModelScope.launch { store.update { it.copy(consentAccepted = true) } }
        connect(device)
    }

    fun dismissConsent() = _state.update { it.copy(consentFor = null) }

    /** Reconecta a mano con el dispositivo perdido, si vuelve a estar enchufado. */
    fun reconnect() {
        val target = _state.value.reconnectTarget ?: return
        _state.value.devices.firstOrNull { it.supported && it.vidPid == target }?.let(::connect)
    }

    fun disconnect() {
        val active = session ?: return
        session = null
        connection?.let { runCatching { it.close() } }
        connection = null
        active.cancel()
        flushPending()
        _state.update { it.copy(phase = BrucePhase.IDLE, device = null, reconnectTarget = null, mirror = it.mirror.copy(streaming = false)) }
    }

    /** Cambia de modo; la réplica se pide al entrar en su modo y se detiene al salir. */
    fun setMode(mode: BruceMode) {
        val previous = _state.value.mode
        if (mode == previous) return
        // Elegir la réplica es una decisión explícita del usuario: levanta la pausa por fallo.
        _state.update { it.copy(mode = mode, mirror = if (mode == BruceMode.MIRROR) it.mirror.copy(held = false) else it.mirror) }
        event("mode $previous -> $mode")
        if (connection == null) return
        if (previous == BruceMode.MIRROR) stopMirror()
        if (mode == BruceMode.MIRROR) startMirror()
    }

    /** Reanuda la réplica pausada tras un fallo; [withDump] = false desactiva antes la foto completa. */
    fun resumeMirror(withDump: Boolean) {
        if (!withDump) updateSettings { it.copy(mirrorDump = false) }
        _state.update { it.copy(mirror = it.mirror.copy(held = false)) }
        event("mirror resumed, dump=${_state.value.settings.mirrorDump}")
        if (connection != null && _state.value.mode == BruceMode.MIRROR) startMirror()
    }

    /** Un fallo del dispositivo con la réplica activa la pausa hasta que el usuario decida. */
    private fun holdMirrorOn(findings: List<DiagnosticFinding>) {
        if (_state.value.mode != BruceMode.MIRROR || findings.none { it.kind in CRASH_KINDS }) return
        if (!_state.value.mirror.held) event("mirror held after ${findings.first { it.kind in CRASH_KINDS }.kind}")
        mirrorStartJob?.cancel()
        _state.update { it.copy(mirror = it.mirror.copy(held = true, streaming = false)) }
    }

    /**
     * Pide una foto completa de la pantalla y que envíe después cada cambio. Para aislar fallos del dispositivo
     * se puede omitir la foto o esperar entre ambos comandos (ajustes de diagnóstico).
     */
    private fun startMirror() {
        val settings = _state.value.settings
        if (settings.mirrorDump) requestDump()
        val wait = if (settings.mirrorDump) settings.mirrorStartDelayMs.toLong() else 0L
        mirrorStartJob?.cancel()
        if (wait > 0) {
            val c = connection
            mirrorStartJob = viewModelScope.launch {
                kotlinx.coroutines.delay(wait)
                if (connection === c && _state.value.mode == BruceMode.MIRROR) sendInternal(MirrorCommands.START)
            }
        } else {
            sendInternal(MirrorCommands.START)
        }
        _state.update { it.copy(mirror = it.mirror.copy(streaming = true)) }
    }

    private fun stopMirror() {
        mirrorStartJob?.cancel()
        sendInternal(MirrorCommands.STOP)
        _state.update { it.copy(mirror = it.mirror.copy(streaming = false)) }
    }

    /** Vuelve a pedir la pantalla completa (si algo se ha quedado mal dibujado). */
    fun refreshMirror() {
        if (connection == null) return
        requestDump()
    }

    private fun requestDump() {
        synchronized(lock) { mirrorDumps++ }
        _state.update { it.copy(stats = it.stats.copy(dumpsRequested = it.stats.dumpsRequested + 1)) }
        sendInternal(MirrorCommands.DUMP)
    }

    fun setDiagnostics(on: Boolean) {
        updateSettings { it.copy(diagnostics = on) }
        if (on) event("diagnostics on") else clearDiagnostics()
    }

    fun setMirrorDump(on: Boolean) = updateSettings { it.copy(mirrorDump = on) }

    fun setMirrorStartDelay(ms: Int) = updateSettings { it.copy(mirrorStartDelayMs = ms) }

    /** Borra registro, contadores y sucesos detectados. */
    fun clearDiagnostics() {
        synchronized(lock) { trace.clear() }
        _state.update { it.copy(traceSize = 0, findings = emptyList(), stats = MirrorStats(connectedAtMs = it.stats.connectedAtMs)) }
    }

    /** Fichero de diagnóstico: resumen, sucesos detectados y registro completo. */
    fun diagnosticsText(): String {
        val s = _state.value
        val snapshot = synchronized(lock) { SerialTrace().also { copy -> trace.entries.forEach(copy::add) } }
        return TraceExport.render(sessionInfo(), appVersion, s.stats, s.findings, snapshot, s.settings.summary())
    }

    fun diagnosticsFileName(): String = TraceExport.fileName()

    fun exportDiagnostics(uri: Uri) = writeDocument(uri, diagnosticsText())

    /** Pulsa un botón del dispositivo; [long] = pulsación larga (Selección larga abre el menú). */
    fun press(key: NavKey, long: Boolean = false) {
        sendInternal(MirrorCommands.nav(key, if (long) MirrorCommands.LONG_PRESS_MS else null))
    }

    /** Envía una línea, escrita a mano o construida por la paleta. Rechaza caracteres de control. */
    fun send(line: String) = send(line, record = true)

    /** Comandos que manda la propia app (réplica): se ven en el terminal pero no entran en el historial. */
    private fun sendInternal(line: String) = send(line, record = false)

    private fun send(line: String, record: Boolean) {
        val c = connection ?: return
        val clean = BruceEncoder.freeLine(line) ?: return
        val settings = _state.value.settings
        synchronized(lock) {
            splitter.sent(clean)
            if (record) history.add(clean)
            if (settings.localEcho) buffer.append("> $clean\n")
        }
        publish()
        val bytes = BruceEncoder.frame(clean, if (settings.crlf) LineEnding.CRLF else LineEnding.LF)
        traceBytes(TraceDirection.TX, bytes)
        write(c, bytes)
    }

    /** Recorre lo enviado en esta sesión: [older] hacia atrás. */
    fun history(older: Boolean): String? = synchronized(lock) { if (older) history.previous() else history.next() }

    /** Tecla de control (Ctrl+C = 3) enviada tal cual, sin fin de línea. */
    fun control(code: Int) {
        val c = connection ?: return
        val bytes = byteArrayOf(code.toByte())
        traceBytes(TraceDirection.TX, bytes)
        write(c, bytes)
    }

    fun setCrlf(crlf: Boolean) = updateSettings { it.copy(crlf = crlf) }

    fun setLocalEcho(on: Boolean) = updateSettings { it.copy(localEcho = on) }

    /** Se aplica en la próxima conexión. */
    fun setBaudRate(baud: Int) = updateSettings { it.copy(baudRate = baud) }

    fun setAutoConnect(on: Boolean) = updateSettings { it.copy(autoConnect = on) }

    fun setMaxLines(lines: Int) = updateSettings { it.copy(maxLines = lines) }

    /** Guarda un comando propio; devuelve el problema si no vale. */
    fun addUserCommand(name: String, line: String): UserCommandProblem? {
        UserCommands.problem(name, line, _state.value.settings.userCommands)?.let { return it }
        val command = UserCommand(name.trim(), line.trim())
        updateSettings { it.copy(userCommands = it.userCommands + command) }
        return null
    }

    fun removeUserCommand(name: String) = updateSettings { s -> s.copy(userCommands = s.userCommands.filterNot { it.name == name }) }

    fun setQuery(query: String?) = _state.update { it.copy(query = query) }

    fun clearOutput() {
        synchronized(lock) {
            buffer = TerminalBuffer(bufferLines)
            splitter = BruceLineSplitter()
        }
        publish()
    }

    /** Texto del registro de la sesión (SPEC-002 §6.6). */
    fun sessionText(): String = SessionExport.render(sessionInfo(), _state.value.output, appVersion)

    private fun sessionInfo(): SessionInfo? {
        val s = _state.value
        return sessionDevice?.let { d ->
            SessionInfo(
                deviceLabel = listOfNotNull(d.manufacturerName, d.productName).joinToString(" ").ifBlank { "USB" },
                vidPid = d.vidPid,
                baudRate = s.settings.baudRate,
                lineEnding = if (s.settings.crlf) LineEnding.CRLF else LineEnding.LF,
                catalogVersion = catalog.version,
            )
        }
    }

    fun exportFileName(): String = SessionExport.fileName()

    fun export(uri: Uri) = writeDocument(uri, sessionText())

    private fun writeDocument(uri: Uri, text: String) {
        viewModelScope.launch {
            val status = try {
                documents.write(uri, text)
                ExportStatus.DONE
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ExportStatus.FAILED
            }
            _state.update { it.copy(export = status) }
        }
    }

    fun dismissExport() = _state.update { it.copy(export = null) }

    fun dismissError() = _state.update { it.copy(error = null) }

    /**
     * Conexión automática con lo recién enchufado: el dispositivo perdido en mitad de la sesión siempre, y una
     * placa Bruce si el usuario activó la autoconexión. Nunca sin el consentimiento ya dado.
     */
    private fun maybeAutoConnect(appeared: List<UsbSerialDevice>) {
        val s = _state.value
        if (!settingsLoaded || s.phase != BrucePhase.IDLE || !s.settings.consentAccepted || appeared.isEmpty()) return
        val target = appeared.firstOrNull { it.supported && it.vidPid == s.reconnectTarget }
            ?: appeared.firstOrNull { it.supported && it.isEspressifNative && s.settings.autoConnect }
        target?.let(::connect)
    }

    private fun updateSettings(change: (BruceSettings) -> BruceSettings) {
        // Se aplica ya en pantalla; el almacén confirma después con el valor guardado.
        applySettings(change(_state.value.settings))
        viewModelScope.launch { store.update(change) }
    }

    private fun applySettings(settings: BruceSettings) {
        if (settings.maxLines != bufferLines) resizeBuffer(settings.maxLines)
        _state.update { it.copy(settings = settings) }
    }

    private fun write(c: SerialConnection, bytes: ByteArray) {
        viewModelScope.launch(writer) {
            try {
                c.write(bytes)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _state.update { it.copy(error = e) }
            }
        }
    }

    /** Líneas completas al búfer; el eco del dispositivo se omite si la app ya muestra lo enviado. */
    private fun received(text: String) {
        if (text.isEmpty()) return
        val hideEcho = _state.value.settings.localEcho
        val snapshots = mutableListOf<List<MirrorOp>>()
        val found = mutableListOf<DiagnosticFinding>()
        var aborted = 0
        synchronized(lock) {
            splitter.feed(text).forEach { line ->
                CrashDetector.scan(line.text, clock())?.let { found += it }
                val wasCollecting = dump.collecting
                when (val r = dump.line(line.text)) {
                    MirrorDumpCollector.Result.NotDump -> {
                        // Volcado interrumpido por otra salida: deja de contar como pendiente.
                        if (wasCollecting) {
                            aborted++
                            if (mirrorDumps > 0) mirrorDumps--
                        }
                        if (!(line.echo && hideEcho)) buffer.append(line.text + "\n")
                    }
                    // El volcado pedido por la réplica no se muestra; el que pide el usuario a mano, sí.
                    MirrorDumpCollector.Result.Consumed -> if (mirrorDumps == 0) buffer.append(line.text + "\n")
                    is MirrorDumpCollector.Result.Complete -> {
                        if (mirrorDumps > 0) mirrorDumps-- else buffer.append(line.text + "\n")
                        snapshots += r.ops
                    }
                }
            }
        }
        if (found.isNotEmpty() || aborted > 0 || snapshots.isNotEmpty()) {
            found.forEach { event("detected ${it.kind}: ${it.line}") }
            holdMirrorOn(found)
            if (aborted > 0) event("dump aborted by other output")
            _state.update {
                it.copy(
                    findings = (it.findings + found).takeLast(MAX_FINDINGS),
                    stats = it.stats.copy(dumpsAborted = it.stats.dumpsAborted + aborted, dumpsCompleted = it.stats.dumpsCompleted + snapshots.size),
                )
            }
        }
        snapshots.forEach { ops ->
            synchronized(lock) { scene.reset(ops) }
            publishMirror()
        }
        publish()
    }

    private fun applyMirror(ops: List<MirrorOp>) {
        synchronized(lock) { ops.forEach(scene::apply) }
        publishMirror()
    }

    private fun publishMirror() {
        val (info, ops) = synchronized(lock) { scene.info to scene.ops }
        _state.update { it.copy(mirror = it.mirror.copy(info = info, ops = ops, version = it.mirror.version + 1)) }
    }

    /** Al cerrar, lo que quedó sin fin de línea pasa al búfer para no perderlo. */
    private fun flushPending() {
        val tail = synchronized(lock) {
            splitter.pending.also {
                if (it.isNotEmpty()) {
                    buffer.append(it + "\n")
                    splitter = BruceLineSplitter()
                }
            }
        }
        // Un pánico suele cortarse sin fin de línea justo antes del reinicio: también se analiza.
        CrashDetector.scan(tail, clock())?.let { f ->
            event("detected ${f.kind}: ${f.line}")
            holdMirrorOn(listOf(f))
            _state.update { it.copy(findings = (it.findings + f).takeLast(MAX_FINDINGS)) }
        }
        publish()
    }

    /** Suceso de la app en el registro de diagnóstico (solo con el ajuste activo). */
    private fun event(note: String) = record(TraceEntry(clock(), TraceDirection.EVENT, note = note))

    private fun traceBytes(direction: TraceDirection, bytes: ByteArray) = record(TraceEntry(clock(), direction, bytes.copyOf()))

    private fun record(entry: TraceEntry) {
        if (!_state.value.settings.diagnostics) return
        val size = synchronized(lock) {
            trace.add(entry)
            trace.size
        }
        _state.update { it.copy(traceSize = size) }
    }

    private fun resizeBuffer(maxLines: Int) {
        synchronized(lock) {
            bufferLines = maxLines
            val old = buffer.toString()
            buffer = TerminalBuffer(maxLines).also { if (old.isNotEmpty()) it.append(old) }
        }
        publish()
    }

    /** Salida visible: líneas completas más la línea en curso (p. ej. el prompt). */
    private fun publish() {
        val all = synchronized(lock) { buffer.toString() + splitter.pending }
        _state.update { it.copy(output = all) }
    }

    override fun onCleared() {
        connection?.let { runCatching { it.close() } }
    }

    private companion object {
        const val MAX_FINDINGS = 50

        /** Mensajes que indican que el dispositivo ha fallado (no el simple motivo de arranque). */
        val CRASH_KINDS = setOf(
            FindingKind.PANIC, FindingKind.BACKTRACE, FindingKind.WATCHDOG, FindingKind.STACK_OVERFLOW,
            FindingKind.HEAP, FindingKind.ABORT, FindingKind.BROWNOUT, FindingKind.REBOOTING,
        )
    }
}
