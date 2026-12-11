// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.InsertDriveFile
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.FolderShared
import androidx.compose.material.icons.outlined.Print
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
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
import com.wgnetaudit.interact.smb.SmbAccessException
import com.wgnetaudit.interact.smb.SmbAuthException
import com.wgnetaudit.interact.smb.SmbEntry
import com.wgnetaudit.interact.smb.SmbShare
import java.text.DateFormat
import java.util.Date

/** Acciones de la pantalla SMB (separadas del ViewModel para poder probarla). */
internal data class SmbActions(
    val onBack: () -> Unit = {},
    val onConnect: (user: String, password: String, domain: String, guest: Boolean) -> Unit = { _, _, _, _ -> },
    val onOpenShare: (SmbShare) -> Unit = {},
    val onOpen: (SmbEntry) -> Unit = {},
    val onUp: () -> Unit = {},
    val onRefresh: () -> Unit = {},
    val onDownload: (SmbEntry) -> Unit = {},
    val onDisconnect: () -> Unit = {},
    val onDismissPreview: () -> Unit = {},
    val onCancelDownload: () -> Unit = {},
    val onDismissDownload: () -> Unit = {},
    val onRemoteExec: () -> Unit = {},
)

@Composable
internal fun SmbScreenRoute(onBack: () -> Unit, onNavigate: (Any) -> Unit, viewModel: SmbViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    var pending by remember { mutableStateOf<SmbEntry?>(null) }
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val entry = pending
        if (uri != null && entry != null) viewModel.download(entry, uri)
        pending = null
    }
    SmbScreen(
        viewModel.target,
        state,
        SmbActions(
            onBack = onBack,
            onConnect = viewModel::connect,
            onOpenShare = viewModel::openShare,
            onOpen = viewModel::open,
            onUp = viewModel::up,
            onRefresh = viewModel::refresh,
            onDownload = { entry ->
                pending = entry
                viewModel.dismissPreview()
                saver.launch(entry.name)
            },
            onDisconnect = viewModel::disconnect,
            onDismissPreview = viewModel::dismissPreview,
            onCancelDownload = viewModel::cancelDownload,
            onDismissDownload = viewModel::dismissDownload,
            onRemoteExec = { onNavigate(RemoteExecRoute(viewModel.target.host.toString(), viewModel.target.port)) },
        ),
    )
}

@Composable
internal fun SmbScreen(target: Target, state: SmbUiState, actions: SmbActions) {
    ClientScaffold(stringResource(R.string.smb_title), target, actions.onBack, state.busy) {
        state.error?.let { error -> item { Notice(NoticeKind.BLOCKING, Icons.Outlined.WarningAmber, stringResource(R.string.interact_error_title), describeSmb(error)) } }
        if (!state.connected) {
            item { SmbLogin(state.busy, actions.onConnect) }
            return@ClientScaffold
        }
        item { ServerCard(state, actions.onDisconnect, actions.onRemoteExec) }
        val share = state.share
        if (share == null) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.smb_shares), style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                    IconButton(onClick = actions.onRefresh, enabled = !state.busy) {
                        Icon(Icons.Outlined.Refresh, contentDescription = stringResource(R.string.ftp_refresh))
                    }
                }
            }
            if (state.shares.isEmpty() && !state.busy) item { Text(stringResource(R.string.smb_no_shares), style = MaterialTheme.typography.bodyMedium) }
            items(state.shares.size) { i -> ShareRow(state.shares[i], state.busy, actions.onOpenShare) }
            return@ClientScaffold
        }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = actions.onUp, enabled = !state.busy) {
                    Icon(Icons.Outlined.ArrowUpward, contentDescription = stringResource(R.string.ftp_up))
                }
                Text(
                    "\\\\$share\\" + state.path.replace('/', '\\'),
                    style = MaterialTheme.typography.titleSmall,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = actions.onRefresh, enabled = !state.busy) {
                    Icon(Icons.Outlined.Refresh, contentDescription = stringResource(R.string.ftp_refresh))
                }
            }
        }
        if (state.entries.isEmpty() && !state.busy) item { Text(stringResource(R.string.ftp_empty), style = MaterialTheme.typography.bodyMedium) }
        items(state.entries.size) { i -> EntryRow(state.entries[i], state.busy, actions) }
    }
    state.preview?.let { preview ->
        val entry = state.entries.firstOrNull { it.name == preview.name && !it.directory }
        AlertDialog(
            onDismissRequest = actions.onDismissPreview,
            title = { Text(preview.name) },
            text = {
                when {
                    preview.tooLarge -> Text(stringResource(R.string.ftp_preview_too_large))
                    preview.text == null -> Text(stringResource(R.string.ftp_preview_binary))
                    else -> Text(
                        preview.text,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()).horizontalScroll(rememberScrollState()),
                    )
                }
            },
            confirmButton = { if (entry != null) TextButton(onClick = { actions.onDownload(entry) }) { Text(stringResource(R.string.ftp_download)) } },
            dismissButton = { TextButton(onClick = actions.onDismissPreview) { Text(stringResource(R.string.interact_close)) } },
        )
    }
    state.download?.let { DownloadDialog(it, actions) }
}

@Composable
private fun SmbLogin(busy: Boolean, onConnect: (String, String, String, Boolean) -> Unit) {
    var user by rememberSaveable { mutableStateOf("") }
    var domain by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var guest by rememberSaveable { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.smb_intro), style = MaterialTheme.typography.bodyMedium)
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth().toggleable(value = guest, role = Role.Checkbox, onValueChange = { guest = it }),
        ) {
            Checkbox(checked = guest, onCheckedChange = null)
            Text(stringResource(R.string.smb_guest), modifier = Modifier.padding(start = 8.dp))
        }
        if (!guest) {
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
        }
        Text(stringResource(R.string.smb_no_retry), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Button(onClick = { onConnect(user, password, domain, guest) }, enabled = !busy && (guest || user.isNotBlank())) {
            Text(stringResource(R.string.ftp_connect))
        }
    }
}

@Composable
private fun ServerCard(state: SmbUiState, onDisconnect: () -> Unit, onRemoteExec: () -> Unit) {
    SectionCard(stringResource(R.string.smb_server), icon = Icons.Outlined.Storage) {
        state.server?.let { s ->
            s.serverName?.let { InfoRow(stringResource(R.string.smb_server_name), it, monospace = true) }
            InfoRow(stringResource(R.string.smb_dialect), s.dialect)
            InfoRow(stringResource(R.string.smb_signing), stringResource(if (s.signingRequired) R.string.smb_signing_required else R.string.smb_signing_optional))
            InfoRow(stringResource(R.string.smb_encryption), stringResource(if (s.encrypted) R.string.smb_yes else R.string.smb_no))
        }
        if (state.guest) InfoRow(stringResource(R.string.smb_session), stringResource(R.string.smb_session_guest))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onDisconnect) { Text(stringResource(R.string.ftp_disconnect)) }
            // Administración remota solo con sesión de usuario (no invitado); la pantalla comprueba Windows+admin.
            if (!state.guest) OutlinedButton(onClick = onRemoteExec) { Text(stringResource(R.string.exec_open)) }
        }
    }
}

@Composable
private fun ShareRow(share: SmbShare, busy: Boolean, onOpen: (SmbShare) -> Unit) {
    val disk = share.type == SmbShare.Type.DISK
    val icon = when (share.type) {
        SmbShare.Type.DISK -> Icons.Outlined.FolderShared
        SmbShare.Type.PRINTER -> Icons.Outlined.Print
        else -> Icons.Outlined.Settings
    }
    val type = stringResource(
        when (share.type) {
            SmbShare.Type.DISK -> R.string.smb_type_disk
            SmbShare.Type.PRINTER -> R.string.smb_type_printer
            SmbShare.Type.IPC -> R.string.smb_type_ipc
            else -> R.string.smb_type_other
        },
    )
    Row(
        Modifier.fillMaxWidth().clickable(enabled = disk && !busy) { onOpen(share) }.padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(icon, contentDescription = null, tint = if (disk) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
        Column(Modifier.weight(1f)) {
            Text(share.name, style = MaterialTheme.typography.bodyLarge)
            val meta = listOfNotNull(type, stringResource(R.string.smb_hidden).takeIf { share.hidden }, share.remark).joinToString(" · ")
            Text(meta, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun EntryRow(entry: SmbEntry, busy: Boolean, actions: SmbActions) {
    val context = LocalContext.current
    Row(
        Modifier.fillMaxWidth().clickable(enabled = !busy) { actions.onOpen(entry) }.padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            if (entry.directory) Icons.Outlined.Folder else Icons.AutoMirrored.Outlined.InsertDriveFile,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
        )
        Column(Modifier.weight(1f)) {
            Text(entry.name, style = MaterialTheme.typography.bodyLarge)
            val meta = listOfNotNull(
                Formatter.formatShortFileSize(context, entry.size).takeIf { !entry.directory },
                entry.modifiedMillis?.let { DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it)) },
                stringResource(R.string.smb_hidden).takeIf { entry.hidden },
            ).joinToString(" · ")
            if (meta.isNotEmpty()) Text(meta, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (!entry.directory) {
            IconButton(onClick = { actions.onDownload(entry) }, enabled = !busy) {
                Icon(Icons.Outlined.Download, contentDescription = stringResource(R.string.ftp_download_name, entry.name))
            }
        }
    }
}

@Composable
private fun DownloadDialog(download: FtpDownload, actions: SmbActions) {
    val context = LocalContext.current
    val finished = download.done || download.error != null
    AlertDialog(
        onDismissRequest = { if (finished) actions.onDismissDownload() },
        title = { Text(download.name) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val size = Formatter.formatShortFileSize(context, download.bytes)
                when {
                    download.error != null -> Text(describeSmb(download.error))
                    download.done -> Text(stringResource(R.string.ftp_download_done, size))
                    else -> {
                        val total = download.total
                        if (total != null && total > 0) {
                            LinearProgressIndicator(progress = { (download.bytes.toFloat() / total).coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
                        } else {
                            LinearProgressIndicator(Modifier.fillMaxWidth())
                        }
                        Text(stringResource(R.string.ftp_download_progress, size))
                    }
                }
            }
        },
        confirmButton = {
            if (finished) {
                TextButton(onClick = actions.onDismissDownload) { Text(stringResource(R.string.interact_close)) }
            } else {
                TextButton(onClick = actions.onCancelDownload) { Text(stringResource(R.string.interact_cancel)) }
            }
        },
    )
}

@Composable
private fun describeSmb(error: Throwable): String = when (error) {
    is SmbAuthException -> stringResource(
        when (error.reason) {
            SmbAuthException.Reason.WRONG_CREDENTIALS -> R.string.smb_error_credentials
            SmbAuthException.Reason.ACCOUNT_DISABLED -> R.string.smb_error_disabled
            SmbAuthException.Reason.PASSWORD_EXPIRED -> R.string.smb_error_expired
            SmbAuthException.Reason.ACCESS_DENIED -> R.string.smb_error_denied
        },
    )
    is SmbAccessException -> stringResource(if (error.denied) R.string.smb_error_denied else R.string.smb_error_not_found)
    else -> describe(error)
}
