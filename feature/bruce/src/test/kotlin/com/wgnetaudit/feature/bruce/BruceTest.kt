// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.bruce

import androidx.compose.runtime.Composable
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import com.wgnetaudit.interact.bruce.BruceCatalog
import com.wgnetaudit.interact.bruce.BruceCommand
import com.wgnetaudit.interact.bruce.BruceSettings
import com.wgnetaudit.interact.bruce.BruceSettingsStore
import com.wgnetaudit.interact.bruce.DiagnosticFinding
import com.wgnetaudit.interact.bruce.FindingKind
import com.wgnetaudit.interact.bruce.MirrorOp
import com.wgnetaudit.interact.bruce.NavKey
import com.wgnetaudit.interact.bruce.ScreenInfo
import com.wgnetaudit.interact.bruce.UserCommand
import com.wgnetaudit.interact.bruce.UserCommandProblem
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.device.usbserial.SerialConfig
import com.wgnetaudit.device.usbserial.SerialConnection
import com.wgnetaudit.device.usbserial.UsbDeviceGoneException
import com.wgnetaudit.device.usbserial.UsbPermissionDeniedException
import com.wgnetaudit.device.usbserial.UsbSerialDevice
import com.wgnetaudit.device.usbserial.UsbSerialPorts
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.consumeAsFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

private val BRUCE = UsbSerialDevice("/dev/bus/usb/001/002", 0x303A, 0x1001, "USB JTAG/serial debug unit", "Espressif", supported = true)
private val MOUSE = UsbSerialDevice("/dev/bus/usb/001/003", 0x046D, 0xC077, "Mouse", "Logitech", supported = false)

private class FakeConnection(override val device: UsbSerialDevice) : SerialConnection {
    val input = Channel<ByteArray>(Channel.UNLIMITED)
    val written = mutableListOf<ByteArray>()
    var closed = false
    override val incoming: Flow<ByteArray> = input.consumeAsFlow()
    override suspend fun write(bytes: ByteArray) {
        written += bytes
    }
    override fun close() {
        closed = true
        input.close()
    }
    fun writtenText() = written.joinToString("") { String(it, Charsets.UTF_8) }
}

private class FakePorts(
    override val hostSupported: Boolean = true,
    var granted: Boolean = false,
    var grantOnRequest: Boolean = true,
) : UsbSerialPorts {
    val list = MutableStateFlow(listOf(BRUCE, MOUSE))
    var requests = 0
    var opens = 0
    var lastConfig: SerialConfig? = null
    var lastConnection: FakeConnection? = null
    override fun devices(): Flow<List<UsbSerialDevice>> = list
    override fun hasPermission(device: UsbSerialDevice) = granted
    override suspend fun requestPermission(device: UsbSerialDevice): Boolean {
        requests++
        granted = grantOnRequest
        return granted
    }
    override suspend fun open(device: UsbSerialDevice, config: SerialConfig): SerialConnection {
        opens++
        lastConfig = config
        return FakeConnection(device).also { lastConnection = it }
    }
}

/** Por defecto con el consentimiento ya dado, para no repetirlo en cada prueba. */
private class FakeStore(initial: BruceSettings = BruceSettings(consentAccepted = true)) : BruceSettingsStore {
    val value = MutableStateFlow(initial)
    override val settings: Flow<BruceSettings> = value
    override suspend fun update(change: (BruceSettings) -> BruceSettings) {
        value.value = change(value.value)
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class BruceViewModelTest {
    private val dispatcher = UnconfinedTestDispatcher()

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private val exported = mutableListOf<String>()

    private fun vm(ports: FakePorts, store: FakeStore = FakeStore()) =
        BruceViewModel(ports, store, dispatcher, { _, text -> exported += text }, "9.9.9")

    @Test
    fun `lista los dispositivos y se actualiza al enchufar`() {
        val ports = FakePorts()
        val vm = vm(ports)
        assertEquals(listOf(BRUCE, MOUSE), vm.state.value.devices)
        ports.list.value = listOf(MOUSE)
        assertEquals(listOf(MOUSE), vm.state.value.devices)
    }

    @Test
    fun `pide permiso, conecta y muestra lo recibido en bruto`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        assertEquals(1, ports.requests)
        assertEquals(BrucePhase.CONNECTED, vm.state.value.phase)
        val conn = ports.lastConnection!!
        conn.input.trySend("\u001B[32mBruce\u001B[0m> ".toByteArray())
        conn.input.trySend("hola\r\n".toByteArray())
        assertEquals("Bruce> hola\n", vm.state.value.output)
    }

    @Test
    fun `no vuelve a pedir permiso si ya esta concedido`() {
        val ports = FakePorts(granted = true)
        vm(ports).connect(BRUCE)
        assertEquals(0, ports.requests)
    }

    @Test
    fun `permiso denegado vuelve a la lista con el error`() {
        val ports = FakePorts(grantOnRequest = false)
        val vm = vm(ports)
        vm.connect(BRUCE)
        val s = vm.state.value
        assertEquals(BrucePhase.IDLE, s.phase)
        assertTrue(s.error is UsbPermissionDeniedException)
        assertNull(ports.lastConnection)
    }

    @Test
    fun `no conecta dispositivos sin driver serie`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(MOUSE)
        assertEquals(BrucePhase.IDLE, vm.state.value.phase)
        assertEquals(0, ports.requests)
    }

    @Test
    fun `envia con el fin de linea elegido y eco local`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        vm.send("help")
        vm.setCrlf(true)
        vm.setLocalEcho(false)
        vm.send("wire uart")
        vm.control(3)
        assertEquals("help\nwire uart\r\n\u0003", ports.lastConnection!!.writtenText())
        assertEquals("> help\n", vm.state.value.output)
        assertEquals("wire uart", vm.history(older = true))
        assertEquals("help", vm.history(older = true))
        assertEquals("wire uart", vm.history(older = false))
    }

    @Test
    fun `los ajustes se guardan y la velocidad se usa al conectar`() {
        val store = FakeStore()
        val ports = FakePorts()
        val vm = vm(ports, store)
        vm.setBaudRate(9_600)
        vm.setCrlf(true)
        vm.setMaxLines(500)
        assertEquals(BruceSettings(baudRate = 9_600, crlf = true, maxLines = 500, consentAccepted = true), store.value.value)
        vm.connect(BRUCE)
        assertEquals(9_600, ports.lastConfig!!.baudRate)
    }

    @Test
    fun `pide consentimiento una vez antes de la primera conexion`() {
        val store = FakeStore(BruceSettings())
        val ports = FakePorts()
        val vm = vm(ports, store)
        vm.connect(BRUCE)
        assertEquals(BRUCE, vm.state.value.consentFor)
        assertEquals(0, ports.opens)
        vm.dismissConsent()
        assertNull(vm.state.value.consentFor)
        vm.connect(BRUCE)
        vm.acceptConsent()
        assertTrue(store.value.value.consentAccepted)
        assertEquals(BrucePhase.CONNECTED, vm.state.value.phase)
    }

    @Test
    fun `reconecta al volver a enchufar lo que se desenchufo en la sesion`() {
        val ports = FakePorts(granted = true)
        val vm = vm(ports)
        vm.connect(BRUCE)
        ports.list.value = listOf(MOUSE)
        ports.lastConnection!!.input.close(UsbDeviceGoneException())
        assertEquals("303A:1001", vm.state.value.reconnectTarget)
        ports.list.value = listOf(MOUSE, BRUCE.copy(name = "/dev/bus/usb/001/009"))
        assertEquals(BrucePhase.CONNECTED, vm.state.value.phase)
        assertEquals(2, ports.opens)
        assertNull(vm.state.value.reconnectTarget)
    }

    @Test
    fun `desconectar a mano no reconecta`() {
        val ports = FakePorts(granted = true)
        val vm = vm(ports)
        vm.connect(BRUCE)
        vm.disconnect()
        ports.list.value = listOf(MOUSE)
        ports.list.value = listOf(MOUSE, BRUCE)
        assertEquals(BrucePhase.IDLE, vm.state.value.phase)
        assertEquals(1, ports.opens)
    }

    @Test
    fun `autoconexion al enchufar solo si esta activada`() {
        val ports = FakePorts(granted = true).apply { list.value = listOf(MOUSE) }
        val store = FakeStore(BruceSettings(consentAccepted = true, autoConnect = false))
        val vm = vm(ports, store)
        ports.list.value = listOf(MOUSE, BRUCE)
        assertEquals(BrucePhase.IDLE, vm.state.value.phase)
        vm.setAutoConnect(true)
        ports.list.value = listOf(MOUSE)
        ports.list.value = listOf(MOUSE, BRUCE)
        assertEquals(BrucePhase.CONNECTED, vm.state.value.phase)
    }

    @Test
    fun `autoconexion nunca sin consentimiento`() {
        val ports = FakePorts(granted = true)
        val vm = vm(ports, FakeStore(BruceSettings(autoConnect = true)))
        assertEquals(BrucePhase.IDLE, vm.state.value.phase)
        assertEquals(0, ports.opens)
        assertNull(vm.state.value.consentFor)
    }

    @Test
    fun `comandos propios validados y guardados`() {
        val store = FakeStore()
        val vm = vm(FakePorts(), store)
        assertNull(vm.addUserCommand(" SD ", "storage list /"))
        assertEquals(UserCommandProblem.DUPLICATE, vm.addUserCommand("sd", "info"))
        assertEquals(listOf(UserCommand("SD", "storage list /")), store.value.value.userCommands)
        vm.removeUserCommand("SD")
        assertTrue(store.value.value.userCommands.isEmpty())
    }

    @Test
    fun `exporta la sesion con cabecera tras desconectar`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        ports.lastConnection!!.input.trySend("Version 1.10\n".toByteArray())
        vm.disconnect()
        val text = vm.sessionText()
        assertTrue(text.startsWith("# WGnetAudit 9.9.9 - Bruce serial session\n"))
        assertTrue("# Device: Espressif USB JTAG/serial debug unit (303A:1001)\n" in text)
        assertTrue(text.endsWith("Version 1.10\n"))
        assertTrue(vm.exportFileName().startsWith("bruce-session-"))
    }

    @Test
    fun `por defecto la replica no pide la pantalla completa`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        vm.setMode(BruceMode.MIRROR)
        assertEquals("display start\n", ports.lastConnection!!.writtenText())
    }

    @Test
    fun `un panico con la replica activa la pausa`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        vm.setMode(BruceMode.MIRROR)
        ports.lastConnection!!.input.trySend("Guru Meditation Error: Core  0 panic'ed (LoadProhibited)\r\n".toByteArray())
        assertTrue(vm.state.value.mirror.held)
        assertTrue(!vm.state.value.mirror.streaming)
    }

    @Test
    fun `tras un reinicio en la replica, la reconexion no vuelve a pedir nada hasta reanudar`() {
        val ports = FakePorts(granted = true)
        val store = FakeStore(BruceSettings(consentAccepted = true, mirrorDump = true))
        val vm = vm(ports, store)
        vm.connect(BRUCE)
        vm.setMode(BruceMode.MIRROR)
        ports.list.value = listOf(MOUSE)
        ports.lastConnection!!.input.close(UsbDeviceGoneException())
        assertTrue(vm.state.value.mirror.held)
        ports.list.value = listOf(MOUSE, BRUCE)
        assertEquals(BrucePhase.CONNECTED, vm.state.value.phase)
        assertEquals("", ports.lastConnection!!.writtenText())
        vm.resumeMirror(withDump = false)
        assertEquals("display start\n", ports.lastConnection!!.writtenText())
        assertTrue(!store.value.value.mirrorDump)
        assertTrue(!vm.state.value.mirror.held)
    }

    @Test
    fun `elegir de nuevo la replica levanta la pausa`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        vm.setMode(BruceMode.MIRROR)
        ports.lastConnection!!.input.trySend("Rebooting...\n".toByteArray())
        vm.setMode(BruceMode.TERMINAL)
        vm.setMode(BruceMode.MIRROR)
        assertTrue(!vm.state.value.mirror.held)
        assertTrue(ports.lastConnection!!.writtenText().endsWith("display stop\ndisplay start\n"))
    }

    @Test
    fun `modo replica pide volcado y cambios, dibuja y se detiene al salir`() {
        val ports = FakePorts()
        val vm = vm(ports, FakeStore(BruceSettings(consentAccepted = true, mirrorDump = true)))
        vm.connect(BRUCE)
        vm.setMode(BruceMode.MIRROR)
        val conn = ports.lastConnection!!
        assertEquals("display dump\ndisplay start\n", conn.writtenText())
        assertTrue(vm.state.value.mirror.streaming)
        // Volcado en hexadecimal: pantalla 240x135 y un relleno azul. No se muestra en el terminal.
        conn.input.trySend("Binary Dump:\nAA 08 63 00 F0 00 87 01 AA 05 00 00 1F\n[End of Dump]\n".toByteArray())
        assertEquals(ScreenInfo(240, 135, 1), vm.state.value.mirror.info)
        assertEquals(listOf(MirrorOp.FillScreen(0x001F)), vm.state.value.mirror.ops)
        assertTrue("Binary Dump" !in vm.state.value.output)
        // Paquete binario en directo, mezclado con texto.
        val rect = byteArrayOf(0xAA.toByte(), 13, 2, 0, 1, 0, 2, 0, 3, 0, 4, 0xF8.toByte(), 0)
        conn.input.trySend("Display: Started async serial\n".toByteArray() + rect)
        assertEquals(MirrorOp.Rect(1, 2, 3, 4, 0xF800, fill = true), vm.state.value.mirror.ops.last())
        assertTrue("Display: Started async serial" in vm.state.value.output)
        vm.press(NavKey.UP)
        vm.press(NavKey.SELECT, long = true)
        vm.setMode(BruceMode.TERMINAL)
        assertTrue(conn.writtenText().endsWith("nav up\nnav sel 500\ndisplay stop\n"))
        assertTrue(!vm.state.value.mirror.streaming)
        assertEquals(null, vm.history(older = true))
    }

    @Test
    fun `detecta panico y reinicio aunque el registro este apagado`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        ports.lastConnection!!.input.trySend("Guru Meditation Error: Core 1 panic'ed (LoadProhibited)\r\nBacktrace: 0x4008".toByteArray())
        ports.lastConnection!!.input.close(UsbDeviceGoneException())
        val kinds = vm.state.value.findings.map { it.kind }
        assertEquals(listOf(FindingKind.PANIC, FindingKind.BACKTRACE), kinds)
        assertEquals(1, vm.state.value.stats.disconnects)
        assertEquals(0, vm.state.value.traceSize)
    }

    @Test
    fun `registro completo con envios, recepciones y sucesos`() {
        val ports = FakePorts()
        val vm = vm(ports, FakeStore(BruceSettings(consentAccepted = true, diagnostics = true)))
        vm.connect(BRUCE)
        vm.send("info")
        ports.lastConnection!!.input.trySend("Version 1.10\n".toByteArray())
        val text = vm.diagnosticsText()
        assertTrue("connected, baud 115200" in text)
        assertTrue("TX  69 6E 66 6F 0A" in text)
        assertTrue("| Version 1.10." in text)
        assertTrue(vm.state.value.traceSize >= 3)
        vm.clearDiagnostics()
        assertEquals(0, vm.state.value.traceSize)
    }

    @Test
    fun `tras un corte con diagnostico pide info y uptime al reconectar`() {
        val ports = FakePorts(granted = true)
        val vm = vm(ports, FakeStore(BruceSettings(consentAccepted = true, diagnostics = true)))
        vm.connect(BRUCE)
        ports.list.value = listOf(MOUSE)
        ports.lastConnection!!.input.close(UsbDeviceGoneException())
        ports.list.value = listOf(MOUSE, BRUCE)
        assertEquals("info\nuptime\n", ports.lastConnection!!.writtenText())
    }

    @Test
    fun `replica sin volcado y con espera entre volcado y start`() {
        val ports = FakePorts()
        val store = FakeStore(BruceSettings(consentAccepted = true, mirrorDump = false))
        val vm = vm(ports, store)
        vm.connect(BRUCE)
        vm.setMode(BruceMode.MIRROR)
        assertEquals("display start\n", ports.lastConnection!!.writtenText())
        vm.setMode(BruceMode.TERMINAL)
        vm.setMirrorDump(true)
        vm.setMirrorStartDelay(1_000)
        vm.setMode(BruceMode.MIRROR)
        assertTrue(ports.lastConnection!!.writtenText().endsWith("display stop\ndisplay dump\n"))
        dispatcher.scheduler.advanceTimeBy(1_001)
        dispatcher.scheduler.runCurrent()
        assertTrue(ports.lastConnection!!.writtenText().endsWith("display dump\ndisplay start\n"))
        assertEquals(1, vm.state.value.stats.dumpsRequested)
    }

    @Test
    fun `al conectar en modo replica la pide directamente`() {
        val ports = FakePorts()
        val vm = vm(ports, FakeStore(BruceSettings(consentAccepted = true, mirrorDump = true)))
        vm.setMode(BruceMode.MIRROR)
        vm.connect(BRUCE)
        assertEquals("display dump\ndisplay start\n", ports.lastConnection!!.writtenText())
    }

    @Test
    fun `un volcado pedido a mano se ve en el terminal`() {
        val ports = FakePorts()
        val vm = vm(ports, FakeStore(BruceSettings(consentAccepted = true, localEcho = false)))
        vm.connect(BRUCE)
        ports.lastConnection!!.input.trySend("Binary Dump:\nAA 05 00 00 00\n[End of Dump]\n".toByteArray())
        assertEquals("Binary Dump:\nAA 05 00 00 00\n[End of Dump]\n", vm.state.value.output)
        assertEquals(listOf(MirrorOp.FillScreen(0)), vm.state.value.mirror.ops)
    }

    @Test
    fun `limite de lineas del terminal`() {
        val ports = FakePorts()
        val vm = vm(ports, FakeStore(BruceSettings(consentAccepted = true, localEcho = false)))
        vm.connect(BRUCE)
        vm.setMaxLines(500)
        ports.lastConnection!!.input.trySend((1..600).joinToString("") { "l$it\n" }.toByteArray())
        val lines = vm.state.value.output.trimEnd('\n').lines()
        assertEquals(500, lines.size)
        assertEquals("l600", lines.last())
    }

    @Test
    fun `desconectar cierra el puerto y conserva la salida`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        val conn = ports.lastConnection!!
        conn.input.trySend("ok\n".toByteArray())
        vm.disconnect()
        assertTrue(conn.closed)
        assertEquals(BrucePhase.IDLE, vm.state.value.phase)
        assertNull(vm.state.value.error)
        assertEquals("ok\n", vm.state.value.output)
    }

    @Test
    fun `oculta el eco del dispositivo si ya se muestra lo enviado`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        vm.send("info")
        ports.lastConnection!!.input.trySend("info\r\nVersion 1.10\r\n# ".toByteArray())
        assertEquals("> info\nVersion 1.10\n# ", vm.state.value.output)
        vm.setLocalEcho(false)
        vm.send("free")
        ports.lastConnection!!.input.trySend("free\r\n".toByteArray())
        assertEquals("> info\nVersion 1.10\n# free\n", vm.state.value.output)
    }

    @Test
    fun `no envia lineas con caracteres de control`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        vm.send("info\rpower off")
        assertEquals("", ports.lastConnection!!.writtenText())
    }

    @Test
    fun `al desconectar conserva la linea a medias`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        ports.lastConnection!!.input.trySend("# ".toByteArray())
        vm.disconnect()
        assertEquals("# \n", vm.state.value.output)
    }

    @Test
    fun `cada comando del catalogo tiene su texto de ayuda`() {
        val vm = vm(FakePorts())
        vm.catalog.commands.forEach { assertTrue(it.id, commandDescription(it.id) != R.string.bruce_cmd_generic) }
    }

    @Test
    fun `desenchufar durante la sesion avisa`() {
        val ports = FakePorts()
        val vm = vm(ports)
        vm.connect(BRUCE)
        ports.lastConnection!!.input.close(UsbDeviceGoneException())
        assertEquals(BrucePhase.IDLE, vm.state.value.phase)
        assertTrue(vm.state.value.error is UsbDeviceGoneException)
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BruceScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private fun show(content: @Composable () -> Unit) = rule.setContent { WgTheme(dynamicColor = false) { content() } }

    @Test
    fun `lista dispositivos y conecta solo los compatibles`() {
        var connected: UsbSerialDevice? = null
        show { BruceScreen(BruceState(devices = listOf(BRUCE, MOUSE)), BruceActions(onConnect = { connected = it })) }
        rule.onNodeWithText("ESP32 with native USB (Bruce)").assertExists()
        rule.onNodeWithText("Not a supported serial device").assertExists()
        rule.onNodeWithText("Connect").performClick()
        assertEquals(BRUCE, connected)
    }

    @Test
    fun `avisa si el movil no tiene OTG`() {
        show { BruceScreen(BruceState(hostSupported = false, devices = listOf(BRUCE)), BruceActions()) }
        rule.onNodeWithText("This phone does not support USB OTG").assertExists()
        rule.onNodeWithText("Connect").assertIsNotEnabled()
    }

    @Test
    fun `terminal envia la linea escrita y desconecta`() {
        var sent: String? = null
        var disconnected = false
        show {
            BruceScreen(
                BruceState(devices = listOf(BRUCE), device = BRUCE, phase = BrucePhase.CONNECTED, output = "Bruce> "),
                BruceActions(onSend = { sent = it }, onDisconnect = { disconnected = true }),
            )
        }
        rule.onNodeWithText("Bruce> ").assertExists()
        rule.onNodeWithText("Command").performTextInput("help")
        rule.onNodeWithContentDescription("Send").performClick()
        assertEquals("help", sent)
        rule.onNodeWithContentDescription("Disconnect").performClick()
        assertTrue(disconnected)
    }

    @Test
    fun `paleta por categorias`() {
        var picked: BruceCommand? = null
        show { CommandPaletteContent(BruceCatalog.DEFAULT, onPick = { picked = it }) }
        rule.onNodeWithText("info").assertExists()
        rule.onNodeWithText("Infrared").performClick()
        rule.onNodeWithText("ir tx <protocol> <address> <value>").performClick()
        assertEquals("ir_tx", picked?.id)
    }

    @Test
    fun `dialogo valida y envia la linea construida`() {
        var sent: String? = null
        show { CommandDialog(BruceCatalog.DEFAULT["ir_rx"]!!, onDismiss = {}) { sent = it } }
        rule.onNodeWithText("seconds (optional)").performTextInput("diez")
        rule.onNodeWithText("Send").performClick()
        rule.onNodeWithText("Must be a whole number.").assertExists()
        assertNull(sent)
        rule.onNodeWithText("diez").performTextClearance()
        rule.onNodeWithText("seconds (optional)").performTextInput("30")
        rule.onNodeWithText("Send").performClick()
        assertEquals("ir rx 30", sent)
    }

    @Test
    fun `el titulo alterna entre los tres modos`() {
        var mode: BruceMode? = null
        show { BruceScreen(BruceState(), BruceActions(onMode = { mode = it })) }
        rule.onNodeWithContentDescription("Change mode. Current mode: Command line").performClick()
        rule.onNodeWithText("Screen mirror").performClick()
        assertEquals(BruceMode.MIRROR, mode)
    }

    @Test
    fun `replica dibuja la pantalla y pulsa botones`() {
        val pressed = mutableListOf<Pair<NavKey, Boolean>>()
        val mirror = MirrorState(ScreenInfo(240, 135, 1), listOf(MirrorOp.FillScreen(0x001F), MirrorOp.Text(10, 10, 2, 0xFFFF, 0x001F, "Bruce", com.wgnetaudit.interact.bruce.TextAlign.LEFT)), streaming = true)
        show {
            BruceScreen(
                BruceState(device = BRUCE, phase = BrucePhase.CONNECTED, mode = BruceMode.MIRROR, mirror = mirror),
                BruceActions(onPress = { k, l -> pressed += k to l }),
            )
        }
        rule.onNodeWithContentDescription("Device screen, 240 × 135").assertExists()
        rule.onNodeWithContentDescription("Up").performClick()
        rule.onNodeWithText("Menu").performScrollTo().performClick()
        assertEquals(listOf(NavKey.UP to false, NavKey.SELECT to true), pressed)
    }

    @Test
    fun `aviso de fallo y panel de diagnostico`() {
        var exported = false
        val finding = DiagnosticFinding(0, FindingKind.STACK_OVERFLOW, "Stack canary watchpoint triggered (loopTask)")
        show {
            BruceScreen(
                BruceState(devices = listOf(BRUCE), findings = listOf(finding), stats = com.wgnetaudit.interact.bruce.MirrorStats(packets = 42)),
                BruceActions(onExportDiagnostics = { exported = true }),
            )
        }
        rule.onNodeWithText("Device failure: stack overflow").assertExists()
        rule.onNodeWithText("Details").performClick()
        rule.onNodeWithText("42").assertExists()
        rule.onNodeWithText("Export log").performScrollTo().performClick()
        assertTrue(exported)
    }

    @Test
    fun `replica en pausa ofrece reanudar con o sin volcado`() {
        val resumed = mutableListOf<Boolean>()
        show {
            BruceScreen(
                BruceState(device = BRUCE, phase = BrucePhase.CONNECTED, mode = BruceMode.MIRROR, mirror = MirrorState(held = true)),
                BruceActions(onResumeMirror = { resumed += it }),
            )
        }
        rule.onNodeWithText("Mirror paused after a device failure").assertExists()
        rule.onNodeWithText("Resume without snapshot").performClick()
        rule.onNodeWithText("Resume").performClick()
        assertEquals(listOf(false, true), resumed)
    }

    @Test
    fun `actualizar pide confirmacion si la foto completa esta desactivada`() {
        var refreshed = 0
        val mirror = MirrorState(ScreenInfo(240, 135, 1), listOf(MirrorOp.FillScreen(0)), streaming = true)
        show {
            BruceScreen(
                BruceState(device = BRUCE, phase = BrucePhase.CONNECTED, mode = BruceMode.MIRROR, mirror = mirror),
                BruceActions(onRefreshMirror = { refreshed++ }),
            )
        }
        rule.onNodeWithText("Refresh").performScrollTo().performClick()
        rule.onNodeWithText("Request full screen?").assertExists()
        assertEquals(0, refreshed)
        rule.onNodeWithText("Request anyway").performClick()
        assertEquals(1, refreshed)
    }

    @Test
    fun `modo interfaz reservado`() {
        show { BruceScreen(BruceState(device = BRUCE, phase = BrucePhase.CONNECTED, mode = BruceMode.UI), BruceActions()) }
        rule.onNodeWithText("This mode is reserved and not defined yet.").assertExists()
    }

    @Test
    fun `consentimiento antes de la primera conexion`() {
        var accepted = false
        show { BruceScreen(BruceState(devices = listOf(BRUCE), consentFor = BRUCE), BruceActions(onAcceptConsent = { accepted = true })) }
        rule.onNodeWithText("Your own hardware only").assertExists()
        rule.onNodeWithText("It is mine, continue").performClick()
        assertTrue(accepted)
    }

    @Test
    fun `aviso de reconexion con el dispositivo de nuevo enchufado`() {
        var reconnect = false
        show { BruceScreen(BruceState(devices = listOf(BRUCE), reconnectTarget = "303A:1001"), BruceActions(onReconnect = { reconnect = true })) }
        rule.onNodeWithText("303A:1001 is plugged in again.").assertExists()
        rule.onNodeWithText("Reconnect").performClick()
        assertTrue(reconnect)
    }

    @Test
    fun `ajustes cambian velocidad y autoconexion`() {
        var baud = 0
        var auto: Boolean? = null
        show { BruceSettingsContent(BruceSettings(), BruceActions(onBaudRate = { baud = it }, onAutoConnect = { auto = it })) }
        rule.onNodeWithText("9600").performClick()
        rule.onNodeWithText("Connect when plugged in").performScrollTo().performClick()
        assertEquals(9_600, baud)
        assertEquals(true, auto)
    }

    @Test
    fun `busqueda filtra la salida y cuenta coincidencias`() {
        show {
            BruceScreen(
                BruceState(device = BRUCE, phase = BrucePhase.CONNECTED, output = "Version 1.10\nfree 100\nversion x\n", query = "version"),
                BruceActions(),
            )
        }
        rule.onNodeWithText("2 matching lines").assertExists()
        rule.onNodeWithContentDescription("Device output").assertTextEquals("Version 1.10\nversion x")
    }

    @Test
    fun `comandos propios en la paleta`() {
        var sent: String? = null
        var added: Pair<String, String>? = null
        show {
            CommandPaletteContent(
                BruceCatalog.DEFAULT,
                onPick = {},
                userCommands = listOf(UserCommand("SD", "storage list /")),
                onSendLine = { sent = it },
                onAddUserCommand = { n, l -> added = n to l; null },
            )
        }
        rule.onNodeWithText("Mine").performClick()
        rule.onNodeWithText("SD").performClick()
        assertEquals("storage list /", sent)
        rule.onNodeWithText("Add command").performClick()
        rule.onNodeWithText("Name").performTextInput("Info")
        rule.onNodeWithText("Command line").performTextInput("info")
        rule.onNodeWithText("Save").performClick()
        assertEquals("Info" to "info", added)
    }

    @Test
    fun `comandos que cambian el dispositivo avisan antes de enviar`() {
        var sent: String? = null
        show { CommandDialog(BruceCatalog.DEFAULT["power"]!!, onDismiss = {}) { sent = it } }
        rule.onNodeWithText("This changes the device").assertExists()
        rule.onNodeWithText("reboot").performClick()
        rule.onNodeWithText("Send").performClick()
        assertEquals("power reboot", sent)
    }
}
