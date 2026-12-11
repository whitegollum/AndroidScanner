// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.bruce

import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import com.wgnetaudit.interact.bruce.UserCommand
import com.wgnetaudit.interact.bruce.UserCommandProblem
import com.wgnetaudit.interact.bruce.UserCommands
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.interact.bruce.ArgError
import com.wgnetaudit.interact.bruce.ArgKind
import com.wgnetaudit.interact.bruce.ArgProblem
import com.wgnetaudit.interact.bruce.BruceCatalog
import com.wgnetaudit.interact.bruce.BruceCategory
import com.wgnetaudit.interact.bruce.BruceCommand
import com.wgnetaudit.interact.bruce.BruceEncoder
import com.wgnetaudit.interact.bruce.Encoded

/** Paleta de comandos (SPEC-002 §6.4) en una hoja inferior. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun CommandPaletteSheet(
    catalog: BruceCatalog,
    userCommands: List<UserCommand>,
    onDismiss: () -> Unit,
    onSendLine: (String) -> Unit,
    onAddUserCommand: (String, String) -> UserCommandProblem?,
    onRemoveUserCommand: (String) -> Unit,
    onPick: (BruceCommand) -> Unit,
) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        CommandPaletteContent(catalog, onPick, userCommands, onSendLine, onAddUserCommand, onRemoveUserCommand)
    }
}

/** Pestaña de los comandos propios; las demás son las categorías del catálogo. */
private const val MINE = "MINE"

@Composable
internal fun CommandPaletteContent(
    catalog: BruceCatalog,
    onPick: (BruceCommand) -> Unit,
    userCommands: List<UserCommand> = emptyList(),
    onSendLine: (String) -> Unit = {},
    onAddUserCommand: (String, String) -> UserCommandProblem? = { _, _ -> null },
    onRemoveUserCommand: (String) -> Unit = {},
) {
    var tab by rememberSaveable { mutableStateOf(BruceCategory.SYSTEM.name) }
    var adding by rememberSaveable { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth()) {
        Text(
            stringResource(R.string.bruce_palette_title),
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.padding(horizontal = 16.dp).semantics { heading() },
        )
        Text(
            stringResource(R.string.bruce_palette_catalog, catalog.version),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp),
        )
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilterChip(selected = tab == MINE, onClick = { tab = MINE }, label = { Text(stringResource(R.string.bruce_cat_mine)) })
            BruceCategory.entries.forEach {
                FilterChip(selected = it.name == tab, onClick = { tab = it.name }, label = { Text(stringResource(categoryLabel(it))) })
            }
        }
        HorizontalDivider()
        val category = BruceCategory.entries.firstOrNull { it.name == tab }
        if (category == null) {
            UserCommandList(userCommands, onSendLine, onRemoveUserCommand, onAdd = { adding = true })
        } else {
            val commands = catalog.byCategory(category)
            LazyColumn {
                items(commands, key = { it.id }) { command ->
                    ListItem(
                        headlineContent = { Text(command.syntax, fontFamily = FontFamily.Monospace) },
                        supportingContent = { Text(stringResource(commandDescription(command.id))) },
                        modifier = Modifier.clickable { onPick(command) },
                    )
                }
            }
        }
    }
    if (adding) {
        UserCommandDialog(onDismiss = { adding = false }) { name, line ->
            onAddUserCommand(name, line).also { if (it == null) adding = false }
        }
    }
}

@Composable
private fun UserCommandList(commands: List<UserCommand>, onSendLine: (String) -> Unit, onRemove: (String) -> Unit, onAdd: () -> Unit) {
    LazyColumn {
        item {
            Text(
                stringResource(R.string.bruce_mine_intro),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
            )
        }
        items(commands, key = { it.name }) { command ->
            ListItem(
                headlineContent = { Text(command.name) },
                supportingContent = { Text(command.line, fontFamily = FontFamily.Monospace) },
                trailingContent = {
                    IconButton(onClick = { onRemove(command.name) }) {
                        Icon(Icons.Outlined.Delete, contentDescription = stringResource(R.string.bruce_mine_delete, command.name))
                    }
                },
                modifier = Modifier.clickable { onSendLine(command.line) },
            )
        }
        item {
            TextButton(onClick = onAdd, enabled = commands.size < UserCommands.MAX, modifier = Modifier.padding(horizontal = 8.dp)) {
                Icon(Icons.Outlined.Add, contentDescription = null)
                Text(stringResource(R.string.bruce_mine_add), modifier = Modifier.padding(start = 4.dp))
            }
        }
    }
}

/** Alta de un comando propio: nombre y línea tal cual se enviará. [onSave] devuelve el problema, si lo hay. */
@Composable
private fun UserCommandDialog(onDismiss: () -> Unit, onSave: (String, String) -> UserCommandProblem?) {
    var name by rememberSaveable { mutableStateOf("") }
    var line by rememberSaveable { mutableStateOf("") }
    var problem by remember { mutableStateOf<UserCommandProblem?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.bruce_mine_add)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it.replace("\n", "") },
                    label = { Text(stringResource(R.string.bruce_mine_name)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = line,
                    onValueChange = { line = it.replace("\n", "") },
                    label = { Text(stringResource(R.string.bruce_mine_line)) },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth(),
                )
                problem?.let { Text(userProblemText(it), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = { TextButton(onClick = { problem = onSave(name, line) }) { Text(stringResource(R.string.bruce_mine_save)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.bruce_cancel)) } },
    )
}

@Composable
private fun userProblemText(problem: UserCommandProblem): String = stringResource(
    when (problem) {
        UserCommandProblem.EMPTY_NAME -> R.string.bruce_mine_err_name
        UserCommandProblem.NAME_TOO_LONG -> R.string.bruce_mine_err_name_long
        UserCommandProblem.EMPTY_LINE -> R.string.bruce_mine_err_line
        UserCommandProblem.CONTROL_CHARS -> R.string.bruce_arg_control
        UserCommandProblem.DUPLICATE -> R.string.bruce_mine_err_duplicate
        UserCommandProblem.TOO_MANY -> R.string.bruce_mine_err_full
    },
)

/**
 * Rellena los argumentos y envía (SPEC-002 §6.4). En los comandos que cambian el dispositivo hace también de
 * confirmación. La validación es la del codificador del protocolo.
 */
@Composable
internal fun CommandDialog(command: BruceCommand, onDismiss: () -> Unit, onSend: (String) -> Unit) {
    val values = remember(command.id) { mutableStateListOf(*Array(command.args.size) { "" }) }
    var errors by remember(command.id) { mutableStateOf(emptyList<ArgError>()) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(command.syntax, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleSmall) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(commandDescription(command.id)), style = MaterialTheme.typography.bodyMedium)
                if (command.confirm) {
                    Notice(NoticeKind.WARNING, Icons.Outlined.WarningAmber, stringResource(R.string.bruce_confirm_title), stringResource(R.string.bruce_confirm_body))
                }
                command.args.forEachIndexed { i, arg ->
                    val error = errors.firstOrNull { it.index == i }
                    val label = if (arg.optional) stringResource(R.string.bruce_arg_optional, arg.name) else arg.name
                    if (arg.kind == ArgKind.CHOICE) {
                        Text(label, style = MaterialTheme.typography.labelMedium)
                        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            arg.choices.forEach { choice ->
                                FilterChip(selected = values[i] == choice, onClick = { values[i] = choice }, label = { Text(choice, fontFamily = FontFamily.Monospace) })
                            }
                        }
                        error?.let { Text(problemText(it.problem), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                    } else {
                        OutlinedTextField(
                            value = values[i],
                            onValueChange = { v -> values[i] = v.replace("\n", "") },
                            label = { Text(label) },
                            placeholder = arg.hint?.let { { Text(it, fontFamily = FontFamily.Monospace) } },
                            singleLine = true,
                            isError = error != null,
                            supportingText = error?.let { { Text(problemText(it.problem)) } },
                            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                            keyboardOptions = KeyboardOptions(
                                keyboardType = if (arg.kind == ArgKind.INT) KeyboardType.Number else KeyboardType.Ascii,
                                autoCorrectEnabled = false,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                when (val encoded = BruceEncoder.encode(command, values.toList())) {
                    is Encoded.Line -> onSend(encoded.text)
                    is Encoded.Invalid -> errors = encoded.errors
                }
            }) { Text(stringResource(R.string.bruce_send)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.bruce_cancel)) } },
    )
}

@Composable
private fun problemText(problem: ArgProblem): String = stringResource(
    when (problem) {
        ArgProblem.MISSING -> R.string.bruce_arg_missing
        ArgProblem.HAS_SPACES -> R.string.bruce_arg_spaces
        ArgProblem.CONTROL_CHARS -> R.string.bruce_arg_control
        ArgProblem.NOT_A_NUMBER -> R.string.bruce_arg_number
        ArgProblem.OUT_OF_RANGE -> R.string.bruce_arg_range
        ArgProblem.NOT_HEX -> R.string.bruce_arg_hex
        ArgProblem.NOT_A_CHOICE -> R.string.bruce_arg_choice
        ArgProblem.GAP -> R.string.bruce_arg_gap
    },
)

@StringRes
internal fun categoryLabel(category: BruceCategory): Int = when (category) {
    BruceCategory.SYSTEM -> R.string.bruce_cat_system
    BruceCategory.POWER -> R.string.bruce_cat_power
    BruceCategory.INFRARED -> R.string.bruce_cat_infrared
    BruceCategory.SUB_GHZ -> R.string.bruce_cat_subghz
    BruceCategory.STORAGE -> R.string.bruce_cat_storage
    BruceCategory.GPIO -> R.string.bruce_cat_gpio
    BruceCategory.AUDIO -> R.string.bruce_cat_audio
    BruceCategory.SCRIPTS -> R.string.bruce_cat_scripts
}

/** Texto de ayuda traducido de cada comando del catálogo; uno sin texto propio usa el genérico. */
@StringRes
internal fun commandDescription(id: String): Int = when (id) {
    "info" -> R.string.bruce_cmd_info
    "free" -> R.string.bruce_cmd_free
    "uptime" -> R.string.bruce_cmd_uptime
    "date" -> R.string.bruce_cmd_date
    "settings" -> R.string.bruce_cmd_settings
    "i2c_scan" -> R.string.bruce_cmd_i2c_scan
    "power" -> R.string.bruce_cmd_power
    "clock" -> R.string.bruce_cmd_clock
    "factory_reset" -> R.string.bruce_cmd_factory_reset
    "ir_rx" -> R.string.bruce_cmd_ir_rx
    "ir_rx_raw" -> R.string.bruce_cmd_ir_rx_raw
    "ir_tx" -> R.string.bruce_cmd_ir_tx
    "ir_tx_file" -> R.string.bruce_cmd_ir_tx_file
    "subghz_rx" -> R.string.bruce_cmd_subghz_rx
    "subghz_rx_raw" -> R.string.bruce_cmd_subghz_rx_raw
    "subghz_tx" -> R.string.bruce_cmd_subghz_tx
    "subghz_tx_file" -> R.string.bruce_cmd_subghz_tx_file
    "storage_list" -> R.string.bruce_cmd_storage_list
    "storage_read" -> R.string.bruce_cmd_storage_read
    "storage_mkdir" -> R.string.bruce_cmd_storage_mkdir
    "storage_remove" -> R.string.bruce_cmd_storage_remove
    "storage_md5" -> R.string.bruce_cmd_storage_md5
    "storage_crc32" -> R.string.bruce_cmd_storage_crc32
    "gpio_mode" -> R.string.bruce_cmd_gpio_mode
    "gpio_set" -> R.string.bruce_cmd_gpio_set
    "gpio_read" -> R.string.bruce_cmd_gpio_read
    "tone" -> R.string.bruce_cmd_tone
    "say" -> R.string.bruce_cmd_say
    "music_player" -> R.string.bruce_cmd_music_player
    "badusb_file" -> R.string.bruce_cmd_badusb_file
    else -> R.string.bruce_cmd_generic
}
