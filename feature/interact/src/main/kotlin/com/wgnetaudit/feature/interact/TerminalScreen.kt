// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.LinkOff
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.interact.shell.ControlKeys
import com.wgnetaudit.interact.shell.SshAuthException
import com.wgnetaudit.interact.shell.SshHostKeyRejectedException

/** Acciones de la pantalla del terminal, agrupadas para las pruebas. */
internal data class TerminalActions(
    val onBack: () -> Unit = {},
    val onConnect: (user: String, password: String) -> Unit = { _, _ -> },
    val onAnswerKey: (Boolean) -> Unit = {},
    val onSend: (line: String, hidden: Boolean) -> Unit = { _, _ -> },
    val onControl: (Int) -> Unit = {},
    val onDisconnect: () -> Unit = {},
    /** Vuelve al formulario de conexión (SSH). */
    val onReset: () -> Unit = {},
    /** Fin de línea del terminal TCP: true = CRLF. */
    val onCrlf: (Boolean) -> Unit = {},
)

@Composable
internal fun TerminalScreenRoute(onBack: () -> Unit, viewModel: TerminalViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    TerminalScreen(
        target = viewModel.target,
        protocol = viewModel.protocol,
        state = state,
        actions = TerminalActions(
            onBack = onBack,
            onConnect = viewModel::connect,
            onAnswerKey = viewModel::answerHostKey,
            onSend = viewModel::send,
            onControl = viewModel::control,
            onDisconnect = viewModel::disconnect,
            onReset = viewModel::reset,
            onCrlf = viewModel::setCrlf,
        ),
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun TerminalScreen(target: Target, protocol: TerminalProtocol, state: TerminalState, actions: TerminalActions) {
    val ssh = protocol == TerminalProtocol.SSH
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            stringResource(
                                when (protocol) {
                                    TerminalProtocol.SSH -> R.string.terminal_title_ssh
                                    TerminalProtocol.TELNET -> R.string.terminal_title_telnet
                                    TerminalProtocol.TCP -> R.string.terminal_title_tcp
                                },
                            ),
                        )
                        Text(target.toString(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                },
                navigationIcon = {
                    IconButton(onClick = actions.onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.interact_back))
                    }
                },
                actions = {
                    if (state.phase == TerminalPhase.CONNECTED) {
                        IconButton(onClick = actions.onDisconnect) {
                            Icon(Icons.Outlined.LinkOff, contentDescription = stringResource(R.string.terminal_disconnect))
                        }
                    }
                },
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).imePadding()) {
            if (state.phase == TerminalPhase.CONNECTING || state.phase == TerminalPhase.CONFIRM_KEY) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            when (state.phase) {
                TerminalPhase.IDLE, TerminalPhase.CONNECTING, TerminalPhase.CONFIRM_KEY ->
                    ConnectForm(protocol, state, enabled = state.phase == TerminalPhase.IDLE, actions = actions)
                TerminalPhase.CONNECTED, TerminalPhase.CLOSED -> Console(protocol, state, actions)
            }
        }
    }
    state.hostKey?.takeIf { state.phase == TerminalPhase.CONFIRM_KEY }?.let { key ->
        AlertDialog(
            onDismissRequest = {},
            title = { Text(stringResource(R.string.terminal_hostkey_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.terminal_hostkey_body))
                    Text(key.type, style = MaterialTheme.typography.labelMedium)
                    SelectionContainer { Text(key.fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = { TextButton(onClick = { actions.onAnswerKey(true) }) { Text(stringResource(R.string.terminal_hostkey_accept)) } },
            dismissButton = { TextButton(onClick = { actions.onAnswerKey(false) }) { Text(stringResource(R.string.terminal_hostkey_reject)) } },
        )
    }
}

@Composable
private fun ConnectForm(protocol: TerminalProtocol, state: TerminalState, enabled: Boolean, actions: TerminalActions) {
    val ssh = protocol == TerminalProtocol.SSH
    var user by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        state.error?.let { error ->
            Notice(NoticeKind.BLOCKING, Icons.Outlined.WarningAmber, stringResource(R.string.interact_error_title), describeTerminal(error))
        }
        if (ssh) {
            Text(stringResource(R.string.terminal_ssh_intro), style = MaterialTheme.typography.bodyMedium)
            OutlinedTextField(user, { user = it }, label = { Text(stringResource(R.string.interact_user)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                password,
                { password = it },
                label = { Text(stringResource(R.string.interact_password)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )
        } else if (protocol == TerminalProtocol.TELNET) {
            Text(stringResource(R.string.terminal_telnet_intro), style = MaterialTheme.typography.bodyMedium)
            Notice(NoticeKind.WARNING, Icons.Outlined.WarningAmber, stringResource(R.string.terminal_telnet_plain_title), stringResource(R.string.terminal_telnet_plain_body))
        } else {
            Text(stringResource(R.string.terminal_tcp_intro), style = MaterialTheme.typography.bodyMedium)
            LineEndingChoice(state.crlf, actions.onCrlf)
        }
        Button(onClick = { actions.onConnect(user.trim(), password) }, enabled = enabled && (!ssh || user.isNotBlank()), modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.terminal_connect))
        }
        Text(stringResource(R.string.terminal_limits), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun androidx.compose.foundation.layout.ColumnScope.Console(protocol: TerminalProtocol, state: TerminalState, actions: TerminalActions) {
    val ssh = protocol == TerminalProtocol.SSH
    val scroll = rememberScrollState()
    LaunchedEffect(state.output.length) { scroll.animateScrollTo(scroll.maxValue) }
    Surface(color = MaterialTheme.colorScheme.surfaceVariant, modifier = Modifier.weight(1f).fillMaxWidth()) {
        Box(Modifier.verticalScroll(scroll).padding(8.dp)) {
            SelectionContainer {
                Text(
                    state.output,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                )
            }
        }
    }
    if (state.phase == TerminalPhase.CLOSED) {
        Row(Modifier.fillMaxWidth().padding(12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.terminal_closed), modifier = Modifier.weight(1f).padding(top = 10.dp))
            OutlinedButton(onClick = { if (ssh) actions.onReset() else actions.onConnect("", "") }) {
                Text(stringResource(if (ssh) R.string.terminal_back_to_form else R.string.terminal_reconnect))
            }
        }
        return
    }
    if (protocol == TerminalProtocol.TCP) {
        Row(Modifier.padding(horizontal = 12.dp)) { LineEndingChoice(state.crlf, actions.onCrlf) }
    }
    InputBar(state.lastCommand, actions)
}

/** Fin de línea del terminal TCP (FR-INT-21). */
@Composable
private fun LineEndingChoice(crlf: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.terminal_line_ending), style = MaterialTheme.typography.bodySmall)
        androidx.compose.material3.FilterChip(selected = crlf, onClick = { onChange(true) }, label = { Text("CRLF") })
        androidx.compose.material3.FilterChip(selected = !crlf, onClick = { onChange(false) }, label = { Text("LF") })
    }
}

@Composable
private fun InputBar(lastCommand: String?, actions: TerminalActions) {
    var line by remember { mutableStateOf("") }
    var hidden by remember { mutableStateOf(false) }
    fun submit() {
        actions.onSend(line, hidden)
        line = ""
    }
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 8.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        KeyButton("Ctrl+C") { actions.onControl(ControlKeys.CTRL_C) }
        KeyButton("Ctrl+D") { actions.onControl(ControlKeys.CTRL_D) }
        KeyButton("Tab") { actions.onControl(ControlKeys.TAB) }
        KeyButton("Esc") { actions.onControl(ControlKeys.ESC) }
        KeyButton("↑", stringResource(R.string.terminal_repeat)) { lastCommand?.let { line = it } }
    }
    Row(Modifier.fillMaxWidth().padding(8.dp)) {
        OutlinedTextField(
            value = line,
            onValueChange = { line = it.replace("\n", "") },
            placeholder = { Text(stringResource(R.string.terminal_input)) },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            visualTransformation = if (hidden) PasswordVisualTransformation() else VisualTransformation.None,
            keyboardOptions = KeyboardOptions(
                keyboardType = if (hidden) KeyboardType.Password else KeyboardType.Ascii,
                autoCorrectEnabled = false,
                imeAction = ImeAction.Send,
            ),
            keyboardActions = KeyboardActions(onSend = { submit() }),
            trailingIcon = {
                IconButton(onClick = { hidden = !hidden }) {
                    Icon(
                        if (hidden) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                        contentDescription = stringResource(if (hidden) R.string.terminal_show_input else R.string.terminal_hide_input),
                    )
                }
            },
            modifier = Modifier.weight(1f),
        )
        IconButton(onClick = { submit() }) {
            Icon(Icons.AutoMirrored.Outlined.Send, contentDescription = stringResource(R.string.terminal_send))
        }
    }
}

@Composable
private fun KeyButton(label: String, description: String? = null, onClick: () -> Unit) {
    val modifier = if (description != null) Modifier.semantics { contentDescription = description } else Modifier
    TextButton(onClick = onClick, modifier = modifier) {
        Text(label, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun describeTerminal(error: Throwable): String = when (error) {
    is SshAuthException -> stringResource(R.string.terminal_error_auth)
    is SshHostKeyRejectedException -> stringResource(R.string.terminal_error_hostkey)
    else -> describe(error)
}
