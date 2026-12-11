// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.interact.smb.ExecResult
import com.wgnetaudit.interact.smb.RemoteExecUnavailable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

private class FakeExecSession(
    private val unavailable: RemoteExecUnavailable? = null,
    private val output: String = "nt authority\\system",
) : RemoteExecSession {
    val commands = mutableListOf<String>()
    var closed = 0

    override fun connect(user: String, password: String, domain: String): RemoteServerInfo {
        unavailable?.let { throw it }
        return RemoteServerInfo("SMB 3.1.1", "PC-CASA")
    }

    override fun run(command: String): ExecResult {
        commands += command
        return ExecResult(command, "WGnetAuditExec_ab12", output, 0, null)
    }

    override fun close() { closed++ }
}

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RemoteExecViewModelTest {
    private val target = Target(Ipv4Address.parse("192.168.1.30"), 445)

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
    fun `entra, confirma y ejecuta un comando`() {
        val smb = FakeExecSession()
        val vm = RemoteExecViewModel(target, { smb }, Dispatchers.IO)
        vm.connect("admin", "x", "CASA")
        waitFor("conectado") { vm.state.value.connected && !vm.state.value.busy }
        assertEquals("PC-CASA", vm.state.value.server?.serverName)

        vm.requestRun("  whoami  ")
        assertEquals("whoami", vm.state.value.pending) // se recorta y espera confirmación
        assertTrue(smb.commands.isEmpty()) // nada se ejecuta sin confirmar

        vm.confirmRun()
        waitFor("ejecutado") { vm.state.value.history.size == 1 && !vm.state.value.busy }
        assertEquals(listOf("whoami"), smb.commands)
        assertTrue(vm.state.value.history[0].output.contains("system"))

        vm.cancelRun()
        vm.disconnect()
        assertFalse(vm.state.value.connected)
    }

    @Test
    fun `un servidor que no es admin muestra el error y no queda conectado`() {
        val smb = FakeExecSession(unavailable = RemoteExecUnavailable(RemoteExecUnavailable.Reason.NOT_ADMIN))
        val vm = RemoteExecViewModel(target, { smb }, Dispatchers.IO)
        vm.connect("user", "x", "")
        waitFor("error") { vm.state.value.error != null && !vm.state.value.busy }
        assertTrue(vm.state.value.error is RemoteExecUnavailable)
        assertFalse(vm.state.value.connected)
        assertEquals(1, smb.closed)
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RemoteExecScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val target = Target(Ipv4Address.parse("192.168.1.30"), 445)

    @Test
    fun `avisa del riesgo y pide credenciales de admin`() {
        rule.setContent { WgTheme(dynamicColor = false) { RemoteExecScreen(target, RemoteExecUiState(), RemoteExecActions()) } }
        rule.onNodeWithText("Runs commands as SYSTEM").assertExists()
        rule.onNodeWithText("Connect").assertIsNotEnabled() // usuario vacío
    }

    @Test
    fun `pide confirmación mostrando el comando exacto`() {
        val state = RemoteExecUiState(connected = true, server = RemoteServerInfo("SMB 3.1.1", "PC-CASA"), pending = "whoami")
        rule.setContent { WgTheme(dynamicColor = false) { RemoteExecScreen(target, state, RemoteExecActions()) } }
        rule.onNodeWithText("Run this command?").assertExists()
        rule.onNodeWithText("whoami").assertExists() // el comando exacto en el diálogo
    }
}
