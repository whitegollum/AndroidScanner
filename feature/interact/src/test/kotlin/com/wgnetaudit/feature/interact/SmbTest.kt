// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.core.ui.theme.WgTheme
import com.wgnetaudit.interact.smb.SmbAuthException
import com.wgnetaudit.interact.smb.SmbCredentials
import com.wgnetaudit.interact.smb.SmbEntry
import com.wgnetaudit.interact.smb.SmbServerInfo
import com.wgnetaudit.interact.smb.SmbShare
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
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
import java.io.OutputStream

private class FakeSmb(private val failAuth: Boolean = false) : SmbSession {
    val logins = mutableListOf<SmbCredentials>()
    var closed = 0

    override fun connect(credentials: SmbCredentials): SmbServerInfo {
        logins += credentials
        if (failAuth) throw SmbAuthException(SmbAuthException.Reason.WRONG_CREDENTIALS)
        return SmbServerInfo("SMB 3.1.1", signingRequired = true, encrypted = false, serverName = "NAS")
    }

    override fun shares() = listOf(SmbShare("Fotos", SmbShare.Type.DISK, null), SmbShare("IPC$", SmbShare.Type.IPC, null))

    override fun list(share: String, path: String): List<SmbEntry> = when (path) {
        "" -> listOf(SmbEntry("2024", true, 0, null, false), SmbEntry("leeme.txt", false, 12, 0, false))
        "2024" -> listOf(SmbEntry("a.jpg", false, 2048, null, false))
        else -> emptyList()
    }

    override fun read(share: String, path: String, out: OutputStream, max: Long, onProgress: (Long) -> Unit): Long {
        val text = "hola mundo\n".toByteArray()
        out.write(text)
        return text.size.toLong()
    }

    override fun close() { closed++ }
}

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SmbViewModelTest {
    private val target = Target(Ipv4Address.parse("192.168.1.20"), 445)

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
    fun `entra, lista recursos, navega, previsualiza y vuelve`() {
        val smb = FakeSmb()
        val vm = SmbViewModel(target, null, { smb }, Dispatchers.IO)
        vm.connect("ana", "x", "", guest = false)
        waitFor("conectado") { vm.state.value.connected && !vm.state.value.busy }
        assertEquals(listOf(SmbCredentials.User("ana", "x", "")), smb.logins)
        assertEquals("SMB 3.1.1", vm.state.value.server?.dialect)
        assertEquals(2, vm.state.value.shares.size)

        vm.openShare(vm.state.value.shares[1]) // IPC$: no se abre
        vm.openShare(vm.state.value.shares[0])
        waitFor("raíz") { vm.state.value.share == "Fotos" && !vm.state.value.busy }
        vm.open(vm.state.value.entries[0])
        waitFor("carpeta") { vm.state.value.path == "2024" && !vm.state.value.busy }
        vm.up()
        waitFor("arriba") { vm.state.value.path == "" && vm.state.value.entries.size == 2 && !vm.state.value.busy }
        vm.open(vm.state.value.entries[1])
        waitFor("vista previa") { vm.state.value.preview != null }
        assertEquals("hola mundo\n", vm.state.value.preview?.text)
        vm.up()
        assertNull(vm.state.value.share)
        vm.disconnect()
        assertTrue(!vm.state.value.connected)
    }

    @Test
    fun `un inicio de sesion fallido no se reintenta y el invitado es explicito`() {
        val smb = FakeSmb(failAuth = true)
        val vm = SmbViewModel(target, null, { smb }, Dispatchers.IO)
        vm.connect("", "", "", guest = true)
        waitFor("error") { vm.state.value.error != null && !vm.state.value.busy }
        assertEquals(listOf<SmbCredentials>(SmbCredentials.Guest), smb.logins)
        assertTrue(vm.state.value.error is SmbAuthException)
        assertTrue(!vm.state.value.connected)
        assertEquals(1, smb.closed)
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SmbScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val target = Target(Ipv4Address.parse("192.168.1.20"), 445)

    @Test
    fun `formulario con invitado explicito`() {
        var sent: List<Any>? = null
        rule.setContent {
            WgTheme(dynamicColor = false) {
                SmbScreen(target, SmbUiState(), SmbActions(onConnect = { u, p, d, g -> sent = listOf(u, p, d, g) }))
            }
        }
        rule.onNodeWithText("Connect").assertIsNotEnabled()
        rule.onNodeWithText("Sign in as guest (no password)").performClick()
        rule.onNodeWithText("Connect").assertIsEnabled().performClick()
        assertEquals(true, sent?.get(3))
    }

    @Test
    fun `muestra servidor y recursos`() {
        val state = SmbUiState(
            connected = true,
            server = SmbServerInfo("SMB 2.1", signingRequired = false, encrypted = false, serverName = "VIEJO-NAS"),
            shares = listOf(SmbShare("Fotos", SmbShare.Type.DISK, "Familia"), SmbShare("ADMIN$", SmbShare.Type.DISK, null)),
        )
        var opened: SmbShare? = null
        rule.setContent { WgTheme(dynamicColor = false) { SmbScreen(target, state, SmbActions(onOpenShare = { opened = it })) } }
        rule.onNodeWithText("SMB 2.1").assertExists()
        rule.onNodeWithText("Not required").assertExists()
        rule.onNodeWithText("Folder · Familia", substring = true).assertExists()
        rule.onNodeWithText("Fotos").performClick()
        assertEquals("Fotos", opened?.name)
    }
}
