// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.ui.component.InfoRow
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.interact.smb.ExecResult
import com.wgnetaudit.interact.smb.RemoteExecUnavailable
import com.wgnetaudit.interact.smb.ScmException
import com.wgnetaudit.interact.smb.SmbAuthException

/** Acciones de la pantalla de ejecución remota (separadas del ViewModel para poder probarla). */
internal data class RemoteExecActions(
    val onBack: () -> Unit = {},
    val onConnect: (user: String, password: String, domain: String) -> Unit = { _, _, _ -> },
    val onRequestRun: (String) -> Unit = {},
    val onConfirmRun: () -> Unit = {},
    val onCancelRun: () -> Unit = {},
    val onDisconnect: () -> Unit = {},
)

@Composable
internal fun RemoteExecScreenRoute(onBack: () -> Unit, viewModel: RemoteExecViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    RemoteExecScreen(
        viewModel.target,
        state,
        RemoteExecActions(
            onBack = onBack,
            onConnect = viewModel::connect,
            onRequestRun = viewModel::requestRun,
            onConfirmRun = viewModel::confirmRun,
            onCancelRun = viewModel::cancelRun,
            onDisconnect = viewModel::disconnect,
        ),
    )
}

@Composable
internal fun RemoteExecScreen(target: Target, state: RemoteExecUiState, actions: RemoteExecActions) {
    ClientScaffold(stringResource(R.string.exec_title), target, actions.onBack, state.busy) {
        item {
            Notice(
                NoticeKind.WARNING,
                Icons.Outlined.WarningAmber,
                stringResource(R.string.exec_warn_title),
                stringResource(R.string.exec_warn_body),
            )
        }
        state.error?.let { error ->
            item { Notice(NoticeKind.BLOCKING, Icons.Outlined.WarningAmber, stringResource(R.string.interact_error_title), describeExec(error)) }
        }
        if (!state.connected) {
            item { RemoteExecLogin(state.busy, actions.onConnect) }
            return@ClientScaffold
        }
        item { ServerCard(state, actions.onDisconnect) }
        item { CommandInput(state.busy, actions.onRequestRun) }
        if (state.history.isNotEmpty()) item { Text(stringResource(R.string.exec_history), style = MaterialTheme.typography.titleSmall) }
        val history = state.history.asReversed()
        items(history.size) { i -> ResultCard(history[i]) }
    }
    if (state.pending != null) ConfirmDialog(state.pending, actions)
}

@Composable
private fun RemoteExecLogin(busy: Boolean, onConnect: (String, String, String) -> Unit) {
    var user by rememberSaveable { mutableStateOf("") }
    var domain by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.exec_intro), style = MaterialTheme.typography.bodyMedium)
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
        OutlinedTextField(domain, { domain = it }, label = { Text(stringResource(R.string.smb_domain)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Text(stringResource(R.string.exec_admin_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Button(onClick = { onConnect(user, password, domain) }, enabled = !busy && user.isNotBlank()) {
            Text(stringResource(R.string.ftp_connect))
        }
    }
}

@Composable
private fun ServerCard(state: RemoteExecUiState, onDisconnect: () -> Unit) {
    SectionCard(stringResource(R.string.smb_server), icon = Icons.Outlined.Storage) {
        state.server?.let { s ->
            s.serverName?.let { InfoRow(stringResource(R.string.smb_server_name), it, monospace = true) }
            InfoRow(stringResource(R.string.smb_dialect), s.dialect)
        }
        OutlinedButton(onClick = onDisconnect) { Text(stringResource(R.string.ftp_disconnect)) }
    }
}

@Composable
private fun CommandInput(busy: Boolean, onRun: (String) -> Unit) {
    var command by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            command,
            { command = it },
            label = { Text(stringResource(R.string.exec_command)) },
            singleLine = true,
            placeholder = { Text("whoami", fontFamily = FontFamily.Monospace) },
            modifier = Modifier.fillMaxWidth(),
        )
        Button(onClick = { onRun(command) }, enabled = !busy && command.isNotBlank()) {
            Icon(Icons.Outlined.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
            Text(stringResource(R.string.exec_run), modifier = Modifier.padding(start = 8.dp))
        }
    }
}

@Composable
private fun ResultCard(result: ExecResult) {
    SectionCard("> ${result.command}") {
        result.note?.let { InfoRow(stringResource(R.string.exec_note), stringResource(noteText(it))) }
        result.exitCode?.let { InfoRow(stringResource(R.string.exec_exit_code), it.toString()) }
        InfoRow(stringResource(R.string.exec_service), result.serviceName)
        val output = result.output.ifBlank { stringResource(R.string.exec_no_output) }
        Text(
            output,
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.fillMaxWidth().heightIn(max = 360.dp).verticalScroll(rememberScrollState()).horizontalScroll(rememberScrollState()),
        )
    }
}

@Composable
private fun ConfirmDialog(command: String, actions: RemoteExecActions) {
    AlertDialog(
        onDismissRequest = actions.onCancelRun,
        icon = { Icon(Icons.Outlined.WarningAmber, contentDescription = null) },
        title = { Text(stringResource(R.string.exec_confirm_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.exec_confirm_body))
                Text(command, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
            }
        },
        confirmButton = { TextButton(onClick = actions.onConfirmRun) { Text(stringResource(R.string.exec_run)) } },
        dismissButton = { TextButton(onClick = actions.onCancelRun) { Text(stringResource(R.string.interact_cancel)) } },
    )
}

private fun noteText(note: ExecResult.Note): Int = when (note) {
    ExecResult.Note.TIMEOUT -> R.string.exec_note_timeout
    ExecResult.Note.NO_OUTPUT -> R.string.exec_note_no_output
    ExecResult.Note.START_FAILED -> R.string.exec_note_start_failed
}

@Composable
private fun describeExec(error: Throwable): String = when (error) {
    is RemoteExecUnavailable -> stringResource(
        when (error.reason) {
            RemoteExecUnavailable.Reason.NOT_WINDOWS -> R.string.exec_error_not_windows
            RemoteExecUnavailable.Reason.NOT_ADMIN -> R.string.exec_error_not_admin
        },
    )
    is SmbAuthException -> stringResource(
        when (error.reason) {
            SmbAuthException.Reason.WRONG_CREDENTIALS -> R.string.smb_error_credentials
            SmbAuthException.Reason.ACCOUNT_DISABLED -> R.string.smb_error_disabled
            SmbAuthException.Reason.PASSWORD_EXPIRED -> R.string.smb_error_expired
            SmbAuthException.Reason.ACCESS_DENIED -> R.string.smb_error_denied
        },
    )
    is ScmException -> stringResource(R.string.exec_error_scm, error.code)
    else -> describe(error)
}
