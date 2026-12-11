// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind

data class MqttActions(
    val onBack: () -> Unit = {},
    val onListen: (user: String, password: String, filter: String, includeSys: Boolean) -> Unit = { _, _, _, _ -> },
    val onStop: () -> Unit = {},
)

@Composable
internal fun MqttScreenRoute(onBack: () -> Unit, viewModel: MqttViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    MqttScreen(viewModel.target, state, MqttActions(onBack, viewModel::listen, viewModel::stop))
}

@Composable
internal fun MqttScreen(target: Target, state: MqttUiState, actions: MqttActions) {
    var user by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf("#") }
    var includeSys by rememberSaveable { mutableStateOf(false) }
    var selected by remember { mutableStateOf<MqttTopic?>(null) }
    ClientScaffold(stringResource(R.string.mqtt_title), target, actions.onBack, state.busy || state.listening) {
        state.error?.let { item { ErrorNotice(it) } }
        if (state.anonymous == true) {
            item {
                Notice(NoticeKind.WARNING, Icons.Outlined.LockOpen, stringResource(R.string.mqtt_anonymous_title), stringResource(R.string.mqtt_anonymous_body))
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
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
                OutlinedTextField(filter, { filter = it }, label = { Text(stringResource(R.string.mqtt_filter)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(
                    Modifier.fillMaxWidth().clickable { includeSys = !includeSys },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(checked = includeSys, onCheckedChange = null)
                    Text(stringResource(R.string.mqtt_include_sys), modifier = Modifier.padding(start = 8.dp))
                }
                Text(stringResource(R.string.mqtt_readonly), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(stringResource(R.string.mqtt_cleartext), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (state.listening || state.busy) {
                    OutlinedButton(onClick = actions.onStop) { Text(stringResource(R.string.mqtt_stop)) }
                } else {
                    Button(onClick = { actions.onListen(user, password, filter, includeSys) }) { Text(stringResource(R.string.mqtt_listen)) }
                }
            }
        }
        if (state.rejected.isNotEmpty()) {
            item { Text(stringResource(R.string.mqtt_rejected, state.rejected.joinToString(", ")), style = MaterialTheme.typography.bodyMedium) }
        }
        if (state.anonymous != null) {
            item {
                Text(stringResource(R.string.mqtt_counts, state.topics.size, state.messages), style = MaterialTheme.typography.titleSmall)
            }
            if (state.topicsFull) item { Text(stringResource(R.string.mqtt_topics_full, MqttViewModel.MAX_TOPICS), style = MaterialTheme.typography.bodySmall) }
            if (state.topics.isEmpty() && state.listening) item { Text(stringResource(R.string.mqtt_waiting), style = MaterialTheme.typography.bodyMedium) }
            items(state.topics.size, key = { state.topics[it].topic }) { i -> TopicRow(state.topics[i]) { selected = it } }
        }
    }
    selected?.let { t ->
        AlertDialog(
            onDismissRequest = { selected = null },
            confirmButton = { TextButton(onClick = { selected = null }) { Text(stringResource(R.string.interact_close)) } },
            icon = { androidx.compose.material3.Icon(Icons.Outlined.Info, contentDescription = null) },
            title = { Text(t.topic, fontFamily = FontFamily.Monospace) },
            text = {
                Column(Modifier.heightIn(max = 400.dp).verticalScroll(rememberScrollState())) {
                    Text(topicMeta(t), style = MaterialTheme.typography.bodySmall)
                    Text(t.value, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                }
            },
        )
    }
}

@Composable
private fun TopicRow(t: MqttTopic, onOpen: (MqttTopic) -> Unit) {
    Column(Modifier.fillMaxWidth().clickable { onOpen(t) }.padding(vertical = 4.dp)) {
        Text(t.topic, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(t.value, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Text(topicMeta(t), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun topicMeta(t: MqttTopic): String = listOfNotNull(
    stringResource(R.string.mqtt_topic_count, t.count),
    stringResource(R.string.mqtt_topic_size, t.size),
    stringResource(R.string.mqtt_retained).takeIf { t.retained },
    stringResource(R.string.mqtt_binary).takeIf { t.binary },
).joinToString(" · ")
