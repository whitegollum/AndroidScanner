// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.annotation.OptIn
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.OpenInNew
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Videocam
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.viewinterop.AndroidView
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.media3.common.MediaItem
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.rtsp.RtspMediaSource
import androidx.media3.ui.PlayerView
import com.wgnetaudit.core.ui.component.InfoRow
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.interact.rtsp.RtspClient
import com.wgnetaudit.interact.rtsp.RtspPathResult
import com.wgnetaudit.interact.rtsp.SdpSession

data class RtspActions(
    val onBack: () -> Unit = {},
    val onDescribe: (path: String, user: String, password: String) -> Unit = { _, _, _ -> },
    val onProbe: (user: String, password: String) -> Unit = { _, _ -> },
    val onPlay: (path: String, user: String, password: String) -> Unit = { _, _, _ -> },
    val onStop: () -> Unit = {},
    val onCancel: () -> Unit = {},
    val onOpenExternal: (path: String, user: String, password: String) -> Unit = { _, _, _ -> },
)

@Composable
internal fun RtspScreenRoute(onBack: () -> Unit, viewModel: RtspViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    RtspScreen(
        viewModel.target,
        state,
        initialPath = viewModel.initialPath,
        actions =
        RtspActions(
            onBack = onBack,
            onDescribe = viewModel::describe,
            onProbe = viewModel::probe,
            onPlay = viewModel::play,
            onStop = viewModel::stop,
            onCancel = viewModel::cancel,
            onOpenExternal = { path, user, password ->
                val creds = user.trim().takeIf { it.isNotEmpty() }?.let { com.wgnetaudit.interact.rtsp.Credentials(it, password) }
                runCatching { RtspClient.playbackUrl(viewModel.target.host, viewModel.target.port, path, creds) }
                    .onSuccess { openExternal(context, it, browsable = false) }
            },
        ),
    )
}

@Composable
internal fun RtspScreen(target: Target, state: RtspUiState, actions: RtspActions, initialPath: String = "/") {
    var path by rememberSaveable { mutableStateOf(initialPath) }
    var user by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    ClientScaffold(stringResource(R.string.rtsp_title), target, actions.onBack, state.busy) {
        state.error?.let { item { ErrorNotice(it) } }
        state.playing?.let { url ->
            item {
                SectionCard(stringResource(R.string.rtsp_video, state.playingPath.orEmpty()), icon = Icons.Outlined.Videocam) {
                    RtspPlayer(url)
                    OutlinedButton(onClick = actions.onStop) { Text(stringResource(R.string.rtsp_stop)) }
                }
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    path,
                    { path = it },
                    label = { Text(stringResource(R.string.rtsp_path)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(user, { user = it }, label = { Text(stringResource(R.string.interact_user_optional)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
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
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { actions.onDescribe(path, user, password) }, enabled = !state.busy) { Text(stringResource(R.string.rtsp_describe)) }
                    OutlinedButton(onClick = { actions.onPlay(path, user, password) }) { Text(stringResource(R.string.rtsp_play)) }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.probeProgress != null) {
                        OutlinedButton(onClick = actions.onCancel) { Text(stringResource(R.string.interact_cancel)) }
                    } else {
                        OutlinedButton(onClick = { actions.onProbe(user, password) }, enabled = !state.busy) { Text(stringResource(R.string.rtsp_probe)) }
                    }
                    OutlinedButton(onClick = { actions.onOpenExternal(path, user, password) }) {
                        Icon(Icons.Outlined.OpenInNew, contentDescription = null)
                        Text(stringResource(R.string.rtsp_external), modifier = Modifier.padding(start = 4.dp))
                    }
                }
            }
        }
        state.probeProgress?.let { (done, total) ->
            item { Text(stringResource(R.string.rtsp_probe_progress, done, total), style = MaterialTheme.typography.bodySmall) }
        }
        state.description?.let { d -> item { DescriptionCard(d) } }
        state.probe?.let { results ->
            item {
                SectionCard(stringResource(R.string.rtsp_probe_results), icon = Icons.Outlined.Info) {
                    if (results.isEmpty()) Text(stringResource(R.string.rtsp_probe_none), style = MaterialTheme.typography.bodyMedium)
                    results.forEach { r ->
                        ProbeRow(r, onSelect = { path = r.path }, onPlay = { actions.onPlay(r.path, user, password) })
                    }
                }
            }
        }
    }
}

@Composable
private fun DescriptionCard(d: RtspDescription) {
    SectionCard(stringResource(R.string.rtsp_answer, d.path), icon = Icons.Outlined.Info) {
        InfoRow(stringResource(R.string.rtsp_status), "${d.status} ${d.reason}", monospace = true)
        d.server?.let { InfoRow(stringResource(R.string.rtsp_server), it, monospace = true) }
        if (d.methods.isNotEmpty()) InfoRow(stringResource(R.string.rtsp_methods), d.methods.joinToString(", "), monospace = true)
        d.authScheme?.let { InfoRow(stringResource(R.string.rtsp_auth), it) }
        when (d.status) {
            RtspClient.UNAUTHORIZED -> Text(stringResource(R.string.rtsp_needs_auth), style = MaterialTheme.typography.bodySmall)
            RtspClient.OK -> if (d.authScheme == null) {
                Notice(NoticeKind.WARNING, Icons.Outlined.Videocam, stringResource(R.string.rtsp_open_title), stringResource(R.string.rtsp_open_body))
            }
        }
        d.sdp?.let { SdpBlock(it) }
    }
}

@Composable
private fun SdpBlock(sdp: SdpSession) {
    sdp.name?.let { InfoRow(stringResource(R.string.rtsp_session), it) }
    sdp.tracks.forEach { t ->
        val value = listOfNotNull(t.codec, t.clockRate?.let { "$it Hz" }, t.resolution).joinToString(" · ").ifEmpty { "—" }
        InfoRow(t.media, value, monospace = true)
    }
}

@Composable
private fun ProbeRow(r: RtspPathResult, onSelect: () -> Unit, onPlay: () -> Unit) {
    val label = when (r.status) {
        RtspClient.OK -> stringResource(R.string.rtsp_probe_ok)
        RtspClient.UNAUTHORIZED -> stringResource(R.string.rtsp_probe_auth)
        else -> r.status.toString()
    }
    Row(Modifier.fillMaxWidth().clickable(onClick = onSelect), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(r.path, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
            val codecs = r.sdp?.tracks?.mapNotNull { it.codec }?.joinToString(", ").orEmpty()
            Text(listOf(label, codecs).filter { it.isNotEmpty() }.joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (r.status == RtspClient.OK || r.status == RtspClient.UNAUTHORIZED) {
            IconButton(onClick = onPlay) { Icon(Icons.Outlined.PlayArrow, contentDescription = stringResource(R.string.rtsp_play_path, r.path)) }
        }
    }
}

/** Reproductor Media3 por RTP sobre TCP (D-42). Se libera al salir de la composición. */
@OptIn(UnstableApi::class)
@Composable
private fun RtspPlayer(url: String) {
    val context = LocalContext.current
    var error by remember(url) { mutableStateOf<String?>(null) }
    val player = remember(url) {
        ExoPlayer.Builder(context).build().apply {
            val source = RtspMediaSource.Factory().setForceUseRtpTcp(true).setTimeoutMs(PLAYER_TIMEOUT_MS).createMediaSource(MediaItem.fromUri(url))
            setMediaSource(source)
            prepare()
            playWhenReady = true
        }
    }
    DisposableEffect(player) {
        val listener = object : Player.Listener {
            override fun onPlayerError(e: PlaybackException) {
                error = e.errorCodeName
            }
        }
        player.addListener(listener)
        onDispose {
            player.removeListener(listener)
            player.release()
        }
    }
    AndroidView(
        factory = { PlayerView(it).apply { this.player = player } },
        modifier = Modifier.fillMaxWidth().aspectRatio(VIDEO_RATIO),
    )
    error?.let { Text(stringResource(R.string.rtsp_player_error, it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
}

private const val PLAYER_TIMEOUT_MS = 8_000L
private const val VIDEO_RATIO = 16f / 9f
