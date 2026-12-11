// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.runtime.Composable
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.interact.shell.ControlKeys
import com.wgnetaudit.interact.shell.ShellSession
import com.wgnetaudit.interact.shell.SshHostKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.LinkedBlockingQueue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TerminalScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val target = Target(Ipv4Address.parse("192.168.1.20"), 22)

    private fun show(content: @Composable () -> Unit) = rule.setContent { WgTheme(dynamicColor = false) { content() } }

    @Test
    fun `formulario ssh exige usuario y envia las credenciales`() {
        var sent: Pair<String, String>? = null
        show { TerminalScreen(target, TerminalProtocol.SSH, state = TerminalState(), actions = TerminalActions(onConnect = { u, p -> sent = u to p })) }
        rule.onNodeWithText("Connect").assertIsNotEnabled()
        rule.onNodeWithText("User").performTextInput("root ")
        rule.onNodeWithText("Password").performTextInput("secreta")
        rule.onNodeWithText("Connect").assertIsEnabled().performClick()
        assertEquals("root" to "secreta", sent)
    }

    @Test
    fun `telnet avisa de que no cifra`() {
        show { TerminalScreen(target, TerminalProtocol.TELNET, state = TerminalState(), actions = TerminalActions()) }
        rule.onNodeWithText("Telnet does not encrypt anything").assertExists()
        rule.onNodeWithText("Connect").assertIsEnabled()
    }

    @Test
    fun `consola muestra la salida, envia lineas, oculta contrasenas y manda teclas`() {
        val lines = mutableListOf<Pair<String, Boolean>>()
        val keys = mutableListOf<Int>()
        val state = TerminalState(phase = TerminalPhase.CONNECTED, output = "BusyBox v1.36\n# ", lastCommand = "uname -a")
        show {
            TerminalScreen(
                target,
                TerminalProtocol.TELNET,
                state = state,
                actions = TerminalActions(onSend = { l, h -> lines += l to h }, onControl = { keys += it }),
            )
        }
        rule.onNodeWithText("BusyBox v1.36", substring = true).assertExists()
        rule.onNodeWithText("Command").performTextInput("ls")
        rule.onNodeWithContentDescription("Send").performClick()
        rule.onNodeWithContentDescription("Hide input (password)").performClick()
        rule.onNodeWithText("Command").performTextInput("clave")
        rule.onNodeWithContentDescription("Send").performClick()
        assertEquals(listOf("ls" to false, "clave" to true), lines)

        rule.onNodeWithText("Ctrl+C").performClick()
        rule.onNodeWithText("Tab").performClick()
        assertEquals(listOf(ControlKeys.CTRL_C, ControlKeys.TAB), keys)
        rule.onNodeWithContentDescription("Repeat last command").performClick()
        rule.onNodeWithText("uname -a").assertExists()
    }

    @Test
    fun `terminal tcp ofrece el fin de linea y conecta sin formulario`() {
        var crlf: Boolean? = null
        var connected = false
        show {
            TerminalScreen(
                target, TerminalProtocol.TCP, state = TerminalState(crlf = true),
                actions = TerminalActions(onCrlf = { crlf = it }, onConnect = { _, _ -> connected = true }),
            )
        }
        rule.onNodeWithText("TCP terminal").assertExists()
        rule.onNodeWithText("LF").performClick()
        assertEquals(false, crlf)
        rule.onNodeWithText("Connect").assertIsEnabled().performClick()
        assertEquals(true, connected)
    }

    @Test
    fun `pide aceptar la huella del servidor`() {
        var answer: Boolean? = null
        val state = TerminalState(phase = TerminalPhase.CONFIRM_KEY, hostKey = SshHostKey("ssh-ed25519", "SHA256:abc123"))
        show { TerminalScreen(target, TerminalProtocol.SSH, state = state, actions = TerminalActions(onAnswerKey = { answer = it })) }
        rule.onNodeWithText("SHA256:abc123").assertExists()
        rule.onNodeWithText("Reject").performClick()
        assertEquals(false, answer)
    }
}

/** Sesión falsa: [read] espera a que el test encole texto; una cadena vacía cierra la sesión. */
private class FakeShell(override val localEcho: Boolean = true) : ShellSession {
    val incoming = LinkedBlockingQueue<String>()
    val sent: MutableList<String> = java.util.Collections.synchronizedList(mutableListOf())
    @Volatile var closed = false

    override fun read(): String? = incoming.take().ifEmpty { null }
    override fun send(line: String) { sent += line }
    override fun sendControl(code: Int) { sent += "^$code" }
    override fun close() {
        closed = true
        incoming.offer("")
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TerminalViewModelTest {
    private val target = Target(Ipv4Address.parse("192.168.1.20"), 23)

    @Before fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())

    @After fun tearDown() = Dispatchers.resetMain()

    private fun waitFor(what: String, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 5_000
        while (!condition()) {
            check(System.currentTimeMillis() < deadline) { "Tiempo agotado esperando: $what" }
            Thread.sleep(10)
        }
    }

    @Test
    fun `sesion telnet con eco local, entrada oculta, teclas y cierre`() {
        val shell = FakeShell(localEcho = true)
        val vm = TerminalViewModel(target, TerminalProtocol.TELNET, opener = { _, _, _, _, _ -> shell }, io = Dispatchers.IO)
        vm.send("antes") // sin sesión no se envía nada
        vm.connect()
        waitFor("conectado") { vm.state.value.phase == TerminalPhase.CONNECTED }
        shell.incoming.offer("login: ")
        waitFor("salida") { vm.state.value.output == "login: " }
        vm.send("root")
        vm.send("clave", hidden = true)
        vm.control(3)
        waitFor("envíos") { shell.sent.size == 3 }
        assertEquals(listOf("root", "clave", "^3"), shell.sent.toList())
        assertEquals("login: root\n", vm.state.value.output)
        assertEquals("root", vm.state.value.lastCommand)
        vm.disconnect()
        waitFor("cerrado") { vm.state.value.phase == TerminalPhase.CLOSED }
        vm.reset()
        assertEquals(TerminalPhase.IDLE, vm.state.value.phase)
    }

    @Test
    fun `terminal tcp pasa el fin de linea vigente al abrir`() {
        val shell = FakeShell(localEcho = true)
        var crlf: (() -> Boolean)? = null
        val vm = TerminalViewModel(target, TerminalProtocol.TCP, opener = { _, _, _, _, c -> crlf = c; shell }, io = Dispatchers.IO)
        vm.setCrlf(false)
        vm.connect()
        waitFor("conectado") { vm.state.value.phase == TerminalPhase.CONNECTED }
        assertEquals(false, crlf?.invoke())
        vm.setCrlf(true)
        assertEquals(true, crlf?.invoke())
        vm.disconnect()
    }

    @Test
    fun `ssh pide la huella y un fallo vuelve al formulario con el error`() {
        val shell = FakeShell(localEcho = false)
        var accepted: Boolean? = null
        val vm = TerminalViewModel(
            target,
            TerminalProtocol.SSH,
            opener = { _, user, _, approve, _ ->
                check(user == "root")
                accepted = approve(SshHostKey("ssh-ed25519", "SHA256:x"))
                if (accepted == true) shell else throw com.wgnetaudit.interact.shell.SshHostKeyRejectedException()
            },
            io = Dispatchers.IO,
        )
        vm.connect("root", "x")
        waitFor("huella") { vm.state.value.phase == TerminalPhase.CONFIRM_KEY }
        assertEquals("SHA256:x", vm.state.value.hostKey?.fingerprint)
        vm.answerHostKey(false)
        waitFor("rechazo") { vm.state.value.phase == TerminalPhase.IDLE && vm.state.value.error != null }
        assertEquals(false, accepted)
        assertNull(vm.state.value.hostKey)

        vm.connect("root", "x")
        waitFor("huella 2") { vm.state.value.phase == TerminalPhase.CONFIRM_KEY }
        vm.answerHostKey(true)
        waitFor("conectado") { vm.state.value.phase == TerminalPhase.CONNECTED }
        vm.send("ls")
        waitFor("envío") { shell.sent.isNotEmpty() }
        assertEquals("", vm.state.value.output) // el PTY remoto hace el eco
        vm.disconnect()
    }
}
