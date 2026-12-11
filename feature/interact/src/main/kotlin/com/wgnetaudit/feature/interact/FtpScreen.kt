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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.InsertDriveFile
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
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
import com.wgnetaudit.interact.ftp.FtpEntry

/** Acciones de la pantalla FTP (separadas del ViewModel para poder probarla). */
data class FtpActions(
    val onBack: () -> Unit = {},
    val onConnect: (String, String) -> Unit = { _, _ -> },
    val onOpen: (FtpEntry) -> Unit = {},
    val onUp: () -> Unit = {},
    val onRefresh: () -> Unit = {},
    val onDownload: (FtpEntry) -> Unit = {},
    val onDisconnect: () -> Unit = {},
    val onDismissPreview: () -> Unit = {},
    val onCancelDownload: () -> Unit = {},
    val onDismissDownload: () -> Unit = {},
)

@Composable
internal fun FtpScreenRoute(onBack: () -> Unit, viewModel: FtpViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    var pending by remember { mutableStateOf<FtpEntry?>(null) }
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val entry = pending
        if (uri != null && entry != null) viewModel.download(entry, uri)
        pending = null
    }
    FtpScreen(
        viewModel.target,
        state,
        FtpActions(
            onBack = onBack,
            onConnect = viewModel::connect,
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
        ),
    )
}

@Composable
internal fun FtpScreen(target: Target, state: FtpUiState, actions: FtpActions) {
    ClientScaffold(stringResource(R.string.ftp_title), target, actions.onBack, state.busy) {
        state.error?.let { item { ErrorNotice(it) } }
        if (!state.connected) {
            item { FtpLogin(state.busy, actions.onConnect) }
            return@ClientScaffold
        }
        item {
            SectionCard(stringResource(R.string.ftp_server), icon = Icons.Outlined.Storage) {
                state.banner?.let { Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) }
                state.system?.let { InfoRow(stringResource(R.string.ftp_system), it, monospace = true) }
                OutlinedButton(onClick = actions.onDisconnect) { Text(stringResource(R.string.ftp_disconnect)) }
            }
        }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = actions.onUp, enabled = state.path != "/" && !state.busy) {
                    Icon(Icons.Outlined.ArrowUpward, contentDescription = stringResource(R.string.ftp_up))
                }
                Text(
                    state.path,
                    style = MaterialTheme.typography.titleSmall,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = actions.onRefresh, enabled = !state.busy) {
                    Icon(Icons.Outlined.Refresh, contentDescription = stringResource(R.string.ftp_refresh))
                }
            }
        }
        if (state.entries.isEmpty() && !state.busy) {
            item { Text(stringResource(R.string.ftp_empty), style = MaterialTheme.typography.bodyMedium) }
        }
        items(state.entries.size) { i -> FtpEntryRow(state.entries[i], state.busy, actions) }
    }
    state.preview?.let { FtpPreviewDialog(it, state.entries.firstOrNull { e -> e.name == it.name }, actions) }
    state.download?.let { FtpDownloadDialog(it, actions) }
}

@Composable
private fun FtpLogin(busy: Boolean, onConnect: (String, String) -> Unit) {
    var user by rememberSaveable { mutableStateOf("anonymous") }
    var password by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Notice(NoticeKind.WARNING, Icons.Outlined.LockOpen, stringResource(R.string.ftp_cleartext_title), stringResource(R.string.ftp_cleartext_body))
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
        Text(stringResource(R.string.interact_credentials_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Button(onClick = { onConnect(user.trim(), password) }, enabled = !busy && user.isNotBlank()) {
            Text(stringResource(R.string.ftp_connect))
        }
    }
}

@Composable
private fun FtpEntryRow(entry: FtpEntry, busy: Boolean, actions: FtpActions) {
    val context = LocalContext.current
    val icon = when (entry.type) {
        FtpEntry.Type.DIRECTORY -> Icons.Outlined.Folder
        FtpEntry.Type.LINK -> Icons.Outlined.Link
        else -> Icons.AutoMirrored.Outlined.InsertDriveFile
    }
    Row(
        Modifier.fillMaxWidth().clickable(enabled = !busy) { actions.onOpen(entry) }.padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Column(Modifier.weight(1f)) {
            Text(entry.name + (entry.target?.let { " → $it" } ?: ""), style = MaterialTheme.typography.bodyLarge)
            val meta = listOfNotNull(entry.size?.let { Formatter.formatShortFileSize(context, it) }, entry.modified).joinToString(" · ")
            if (meta.isNotEmpty()) Text(meta, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (entry.type == FtpEntry.Type.FILE || entry.type == FtpEntry.Type.OTHER) {
            IconButton(onClick = { actions.onDownload(entry) }, enabled = !busy) {
                Icon(Icons.Outlined.Download, contentDescription = stringResource(R.string.ftp_download_name, entry.name))
            }
        }
    }
}

@Composable
private fun FtpPreviewDialog(preview: FtpPreview, entry: FtpEntry?, actions: FtpActions) {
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
        confirmButton = {
            if (entry != null) TextButton(onClick = { actions.onDownload(entry) }) { Text(stringResource(R.string.ftp_download)) }
        },
        dismissButton = { TextButton(onClick = actions.onDismissPreview) { Text(stringResource(R.string.interact_close)) } },
    )
}

@Composable
private fun FtpDownloadDialog(download: FtpDownload, actions: FtpActions) {
    val context = LocalContext.current
    val finished = download.done || download.error != null
    AlertDialog(
        onDismissRequest = { if (finished) actions.onDismissDownload() },
        title = { Text(download.name) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val size = Formatter.formatShortFileSize(context, download.bytes)
                when {
                    download.error != null -> Text(describe(download.error))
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
