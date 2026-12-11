// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.bruce

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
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
import androidx.compose.material.icons.automirrored.outlined.List
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.DeleteSweep
import androidx.compose.material.icons.outlined.Gavel
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.KeyboardArrowUp
import androidx.compose.material.icons.outlined.LinkOff
import androidx.compose.material.icons.outlined.Save
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Usb
import androidx.compose.material.icons.outlined.UsbOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.device.usbserial.UnsupportedUsbDeviceException
import com.wgnetaudit.device.usbserial.UsbDeviceGoneException
import com.wgnetaudit.device.usbserial.UsbPermissionDeniedException
import com.wgnetaudit.device.usbserial.UsbSerialDevice
import com.wgnetaudit.interact.bruce.BruceCatalog
import com.wgnetaudit.interact.bruce.NavKey
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.MoreVert
import com.wgnetaudit.interact.bruce.UserCommandProblem
import androidx.compose.foundation.clickable
import androidx.compose.material.icons.outlined.ArrowDropDown
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.automirrored.outlined.ScreenShare
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.ui.semantics.Role
import com.wgnetaudit.interact.bruce.matchingLines
import com.wgnetaudit.interact.shell.ControlKeys

/** Acciones de la pantalla, agrupadas para las pruebas. */
internal data class BruceActions(
    val onBack: () -> Unit = {},
    val onConnect: (UsbSerialDevice) -> Unit = {},
    val onDisconnect: () -> Unit = {},
    val onReconnect: () -> Unit = {},
    val onAcceptConsent: () -> Unit = {},
    val onDismissConsent: () -> Unit = {},
    val onSend: (String) -> Unit = {},
    val onControl: (Int) -> Unit = {},
    /** Historial de lo enviado: true = más antiguo. */
    val onHistory: (Boolean) -> String? = { null },
    val onCrlf: (Boolean) -> Unit = {},
    val onLocalEcho: (Boolean) -> Unit = {},
    val onBaudRate: (Int) -> Unit = {},
    val onAutoConnect: (Boolean) -> Unit = {},
    val onMaxLines: (Int) -> Unit = {},
    val onClear: () -> Unit = {},
    val onQuery: (String?) -> Unit = {},
    val onExport: () -> Unit = {},
    val onDismissExport: () -> Unit = {},
    val onDismissError: () -> Unit = {},
    val onAddUserCommand: (String, String) -> UserCommandProblem? = { _, _ -> null },
    val onRemoveUserCommand: (String) -> Unit = {},
    val onMode: (BruceMode) -> Unit = {},
    /** Botón del dispositivo; true = pulsación larga. */
    val onPress: (NavKey, Boolean) -> Unit = { _, _ -> },
    val onRefreshMirror: () -> Unit = {},
    val onDiagnostics: (Boolean) -> Unit = {},
    val onMirrorDump: (Boolean) -> Unit = {},
    val onMirrorDelay: (Int) -> Unit = {},
    val onExportDiagnostics: () -> Unit = {},
    val onClearDiagnostics: () -> Unit = {},
    /** Reanuda la réplica pausada; false = sin volcado completo. */
    val onResumeMirror: (Boolean) -> Unit = {},
)

@Composable
internal fun BruceScreenRoute(onBack: () -> Unit, viewModel: BruceViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val exporter = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        uri?.let(viewModel::export)
    }
    val diagnosticsExporter = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        uri?.let(viewModel::exportDiagnostics)
    }
    BruceScreen(
        state = state,
        catalog = viewModel.catalog,
        actions = BruceActions(
            onBack = onBack,
            onConnect = viewModel::connect,
            onDisconnect = viewModel::disconnect,
            onReconnect = viewModel::reconnect,
            onAcceptConsent = viewModel::acceptConsent,
            onDismissConsent = viewModel::dismissConsent,
            onSend = viewModel::send,
            onControl = viewModel::control,
            onHistory = viewModel::history,
            onCrlf = viewModel::setCrlf,
            onLocalEcho = viewModel::setLocalEcho,
            onBaudRate = viewModel::setBaudRate,
            onAutoConnect = viewModel::setAutoConnect,
            onMaxLines = viewModel::setMaxLines,
            onClear = viewModel::clearOutput,
            onQuery = viewModel::setQuery,
            onExport = { exporter.launch(viewModel.exportFileName()) },
            onDismissExport = viewModel::dismissExport,
            onDismissError = viewModel::dismissError,
            onAddUserCommand = viewModel::addUserCommand,
            onRemoveUserCommand = viewModel::removeUserCommand,
            onMode = viewModel::setMode,
            onPress = viewModel::press,
            onRefreshMirror = viewModel::refreshMirror,
            onDiagnostics = viewModel::setDiagnostics,
            onMirrorDump = viewModel::setMirrorDump,
            onMirrorDelay = viewModel::setMirrorStartDelay,
            onExportDiagnostics = { diagnosticsExporter.launch(viewModel.diagnosticsFileName()) },
            onClearDiagnostics = viewModel::clearDiagnostics,
            onResumeMirror = viewModel::resumeMirror,
        ),
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun BruceScreen(state: BruceState, actions: BruceActions, catalog: BruceCatalog = BruceCatalog.DEFAULT) {
    val connected = state.phase == BrucePhase.CONNECTED
    var paletteOpen by rememberSaveable { mutableStateOf(false) }
    var settingsOpen by rememberSaveable { mutableStateOf(false) }
    var diagnosticsOpen by rememberSaveable { mutableStateOf(false) }
    var pickedId by rememberSaveable { mutableStateOf<String?>(null) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        ModeSelector(state.mode, actions.onMode)
                        state.device?.takeIf { connected }?.let {
                            Text(
                                stringResource(R.string.bruce_connected_to, it.label(), it.vidPid),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = actions.onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.bruce_back))
                    }
                },
                actions = {
                    val terminal = state.mode == BruceMode.TERMINAL
                    if (connected && terminal && state.output.isNotEmpty()) {
                        IconButton(onClick = { actions.onQuery(if (state.query == null) "" else null) }) {
                            Icon(Icons.Outlined.Search, contentDescription = stringResource(R.string.bruce_search))
                        }
                    }
                    if (connected) {
                        IconButton(onClick = actions.onDisconnect) {
                            Icon(Icons.Outlined.LinkOff, contentDescription = stringResource(R.string.bruce_disconnect))
                        }
                    }
                    var menu by remember { mutableStateOf(false) }
                    Box {
                        IconButton(onClick = { menu = true }) {
                            Icon(Icons.Outlined.MoreVert, contentDescription = stringResource(R.string.bruce_more))
                        }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.bruce_settings)) },
                                leadingIcon = { Icon(Icons.Outlined.Settings, contentDescription = null) },
                                onClick = { menu = false; settingsOpen = true },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.bruce_diag_title)) },
                                leadingIcon = { Icon(Icons.Outlined.BugReport, contentDescription = null) },
                                onClick = { menu = false; diagnosticsOpen = true },
                            )
                            // La salida se conserva al desconectar: se puede exportar también después.
                            if (state.output.isNotEmpty()) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.bruce_export)) },
                                    leadingIcon = { Icon(Icons.Outlined.Save, contentDescription = null) },
                                    onClick = { menu = false; actions.onExport() },
                                )
                            }
                            if (connected && terminal) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.bruce_clear)) },
                                    leadingIcon = { Icon(Icons.Outlined.DeleteSweep, contentDescription = null) },
                                    onClick = { menu = false; actions.onClear() },
                                )
                            }
                        }
                    }
                },
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).imePadding()) {
            if (state.phase == BrucePhase.PERMISSION || state.phase == BrucePhase.CONNECTING) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            state.export?.let { status ->
                val done = status == ExportStatus.DONE
                Notice(
                    if (done) NoticeKind.INFO else NoticeKind.WARNING,
                    if (done) Icons.Outlined.CheckCircle else Icons.Outlined.WarningAmber,
                    stringResource(if (done) R.string.bruce_export_done else R.string.bruce_export_failed),
                    stringResource(if (done) R.string.bruce_export_done_body else R.string.bruce_export_failed_body),
                    Modifier.padding(8.dp).semantics { liveRegion = LiveRegionMode.Polite },
                    action = { TextButton(onClick = actions.onDismissExport) { Text(stringResource(R.string.bruce_ok)) } },
                )
            }
            // Fallo del dispositivo detectado en su salida (pánico, reinicio…): siempre visible hasta borrarlo.
            state.findings.lastOrNull()?.let { f ->
                Notice(
                    NoticeKind.WARNING,
                    Icons.Outlined.BugReport,
                    stringResource(R.string.bruce_finding_notice, stringResource(findingLabel(f.kind))),
                    f.line,
                    Modifier.padding(8.dp).semantics { liveRegion = LiveRegionMode.Polite },
                    action = { TextButton(onClick = { diagnosticsOpen = true }) { Text(stringResource(R.string.bruce_finding_view)) } },
                )
            }
            val terminal = state.mode == BruceMode.TERMINAL
            if (connected && terminal && state.query != null) SearchBar(state.query, state.output, actions.onQuery)
            when {
                !connected -> DeviceList(state, actions)
                state.mode == BruceMode.TERMINAL -> Console(state, actions, onOpenPalette = { paletteOpen = true })
                state.mode == BruceMode.MIRROR -> MirrorView(state.mirror, actions, state.settings.mirrorDump)
                else -> UiModePlaceholder()
            }
        }
    }
    if (connected && paletteOpen && state.mode == BruceMode.TERMINAL) {
        CommandPaletteSheet(
            catalog = catalog,
            userCommands = state.settings.userCommands,
            onDismiss = { paletteOpen = false },
            onSendLine = { line ->
                paletteOpen = false
                actions.onSend(line)
            },
            onAddUserCommand = actions.onAddUserCommand,
            onRemoveUserCommand = actions.onRemoveUserCommand,
        ) { command ->
            paletteOpen = false
            // Sin argumentos ni riesgo se envía al tocar; si no, el diálogo pide los datos o la confirmación.
            if (command.args.isEmpty() && !command.confirm) actions.onSend(command.template) else pickedId = command.id
        }
    }
    pickedId?.let { catalog[it] }?.takeIf { connected }?.let { command ->
        CommandDialog(command, onDismiss = { pickedId = null }) { line ->
            pickedId = null
            actions.onSend(line)
        }
    }
    if (settingsOpen) {
        BruceSettingsSheet(state.settings, actions, onDismiss = { settingsOpen = false })
    }
    if (diagnosticsOpen) {
        DiagnosticsSheet(state, actions, onDismiss = { diagnosticsOpen = false })
    }
    state.consentFor?.let { device -> ConsentDialog(device, actions) }
}

/** Título pulsable: alterna entre línea de comandos, réplica de pantalla e interfaz de usuario. */
@Composable
private fun ModeSelector(mode: BruceMode, onMode: (BruceMode) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val current = stringResource(modeLabel(mode))
    val description = stringResource(R.string.bruce_mode_change, current)
    Box {
        Row(
            Modifier
                .clickable(role = Role.Button) { open = true }
                .semantics(mergeDescendants = true) { contentDescription = description },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column {
                Text(stringResource(R.string.bruce_title_short))
                Text(current, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
            }
            Icon(Icons.Outlined.ArrowDropDown, contentDescription = null)
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            BruceMode.entries.forEach { m ->
                DropdownMenuItem(
                    text = { Text(stringResource(modeLabel(m))) },
                    leadingIcon = {
                        Icon(
                            when (m) {
                                BruceMode.TERMINAL -> Icons.Outlined.Terminal
                                BruceMode.MIRROR -> Icons.AutoMirrored.Outlined.ScreenShare
                                BruceMode.UI -> Icons.Outlined.Dashboard
                            },
                            contentDescription = null,
                        )
                    },
                    trailingIcon = { if (m == mode) Icon(Icons.Outlined.Check, contentDescription = null) },
                    onClick = {
                        open = false
                        onMode(m)
                    },
                )
            }
        }
    }
}

private fun modeLabel(mode: BruceMode): Int = when (mode) {
    BruceMode.TERMINAL -> R.string.bruce_mode_terminal
    BruceMode.MIRROR -> R.string.bruce_mode_mirror
    BruceMode.UI -> R.string.bruce_mode_ui
}

/** Autorización (SPEC-002 §6.2): una vez, antes de la primera conexión; se recuerda. */
@Composable
private fun ConsentDialog(device: UsbSerialDevice, actions: BruceActions) {
    AlertDialog(
        onDismissRequest = actions.onDismissConsent,
        icon = { Icon(Icons.Outlined.Gavel, contentDescription = null) },
        title = { Text(stringResource(R.string.bruce_consent_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.bruce_consent_body, device.label(), device.vidPid))
                Text(
                    stringResource(R.string.bruce_consent_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = actions.onAcceptConsent) { Text(stringResource(R.string.bruce_consent_accept)) } },
        dismissButton = { TextButton(onClick = actions.onDismissConsent) { Text(stringResource(R.string.bruce_cancel)) } },
    )
}

@Composable
private fun DeviceList(state: BruceState, actions: BruceActions) {
    val busy = state.phase != BrucePhase.IDLE
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!state.hostSupported) {
            Notice(NoticeKind.BLOCKING, Icons.Outlined.WarningAmber, stringResource(R.string.bruce_no_otg_title), stringResource(R.string.bruce_no_otg_body))
        }
        state.reconnectTarget?.let { target ->
            val present = state.devices.any { it.supported && it.vidPid == target }
            Notice(
                NoticeKind.WARNING,
                Icons.Outlined.UsbOff,
                stringResource(R.string.bruce_reconnect_title),
                stringResource(if (present) R.string.bruce_reconnect_present else R.string.bruce_reconnect_waiting, target),
                Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                action = { TextButton(onClick = actions.onReconnect, enabled = present && !busy) { Text(stringResource(R.string.bruce_reconnect)) } },
            )
        }
        state.error?.takeIf { state.reconnectTarget == null || it !is UsbDeviceGoneException }?.let {
            Notice(
                NoticeKind.WARNING,
                Icons.Outlined.WarningAmber,
                stringResource(R.string.bruce_error_title),
                describeBruce(it),
                Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                action = { TextButton(onClick = actions.onDismissError) { Text(stringResource(R.string.bruce_ok)) } },
            )
        }
        Text(stringResource(R.string.bruce_intro), style = MaterialTheme.typography.bodyMedium)
        when (state.phase) {
            BrucePhase.PERMISSION -> StatusText(stringResource(R.string.bruce_waiting_permission))
            BrucePhase.CONNECTING -> StatusText(stringResource(R.string.bruce_connecting))
            else -> Unit
        }
        if (state.settings.autoConnect) {
            Text(
                stringResource(R.string.bruce_autoconnect_on),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (state.devices.isEmpty()) {
            Text(
                stringResource(R.string.bruce_no_devices),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        state.devices.forEach { device -> DeviceCard(device, enabled = !busy && state.hostSupported, onConnect = { actions.onConnect(device) }) }
    }
}

@Composable
private fun StatusText(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
}

@Composable
private fun DeviceCard(device: UsbSerialDevice, enabled: Boolean, onConnect: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(Icons.Outlined.Usb, contentDescription = null)
            Column(Modifier.weight(1f)) {
                Text(device.label(), style = MaterialTheme.typography.titleSmall)
                Text(device.vidPid, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                Text(
                    stringResource(
                        when {
                            device.isEspressifNative -> R.string.bruce_device_esp32
                            device.supported -> R.string.bruce_device_serial
                            else -> R.string.bruce_device_unsupported
                        },
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (device.supported) {
                val description = stringResource(R.string.bruce_connect_to, device.label())
                Button(onClick = onConnect, enabled = enabled, modifier = Modifier.semantics { contentDescription = description }) {
                    Text(stringResource(R.string.bruce_connect))
                }
            }
        }
    }
}

/** Búsqueda en la salida (SPEC-002 §6.3): filtra las líneas que coinciden y resalta el texto buscado. */
@Composable
private fun SearchBar(query: String, output: String, onQuery: (String?) -> Unit) {
    val count = remember(query, output) { matchingLines(output, query).size }
    Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(
            value = query,
            onValueChange = { onQuery(it.replace("\n", "")) },
            placeholder = { Text(stringResource(R.string.bruce_search_hint)) },
            singleLine = true,
            supportingText = if (query.isNotBlank()) {
                { Text(pluralStringResource(R.plurals.bruce_search_count, count, count), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
            } else {
                null
            },
            modifier = Modifier.weight(1f),
        )
        IconButton(onClick = { onQuery(null) }) {
            Icon(Icons.Outlined.Close, contentDescription = stringResource(R.string.bruce_search_close))
        }
    }
}

@Composable
private fun ColumnScope.Console(state: BruceState, actions: BruceActions, onOpenPalette: () -> Unit) {
    val scroll = rememberScrollState()
    val query = state.query?.trim().orEmpty()
    val shown: AnnotatedString = remember(state.output, query) { highlight(if (query.isEmpty()) state.output else matchingLines(state.output, query).joinToString("\n"), query) }
    LaunchedEffect(state.output.length, query) { if (query.isEmpty()) scroll.animateScrollTo(scroll.maxValue) }
    state.error?.let {
        Notice(
            NoticeKind.WARNING,
            Icons.Outlined.WarningAmber,
            stringResource(R.string.bruce_error_title),
            describeBruce(it),
            Modifier.padding(8.dp),
            action = { TextButton(onClick = actions.onDismissError) { Text(stringResource(R.string.bruce_ok)) } },
        )
    }
    val outputDescription = stringResource(R.string.bruce_output_description)
    Surface(color = MaterialTheme.colorScheme.surfaceVariant, modifier = Modifier.weight(1f).fillMaxWidth()) {
        Box(Modifier.verticalScroll(scroll).padding(8.dp)) {
            SelectionContainer {
                Text(
                    if (state.output.isEmpty()) AnnotatedString(stringResource(R.string.bruce_output_empty)) else shown,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.horizontalScroll(rememberScrollState()).semantics { contentDescription = outputDescription },
                )
            }
        }
    }
    Row(
        Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        FilledTonalButton(onClick = onOpenPalette) {
            Icon(Icons.AutoMirrored.Outlined.List, contentDescription = null)
            Text(stringResource(R.string.bruce_palette_open), modifier = Modifier.padding(start = 4.dp))
        }
        Text(stringResource(R.string.bruce_line_ending), style = MaterialTheme.typography.bodySmall)
        FilterChip(selected = !state.settings.crlf, onClick = { actions.onCrlf(false) }, label = { Text("LF") })
        FilterChip(selected = state.settings.crlf, onClick = { actions.onCrlf(true) }, label = { Text("CRLF") })
        val ctrlC = stringResource(R.string.bruce_ctrl_c)
        TextButton(onClick = { actions.onControl(ControlKeys.CTRL_C) }, modifier = Modifier.semantics { contentDescription = ctrlC }) {
            Text("Ctrl+C", fontFamily = FontFamily.Monospace)
        }
    }
    InputBar(actions)
}

private fun highlight(text: String, query: String): AnnotatedString {
    if (query.isEmpty()) return AnnotatedString(text)
    return buildAnnotatedString {
        append(text)
        var from = 0
        while (true) {
            val i = text.indexOf(query, from, ignoreCase = true)
            if (i < 0) break
            addStyle(SpanStyle(fontWeight = FontWeight.Bold, background = androidx.compose.ui.graphics.Color(0x66FFD54F)), i, i + query.length)
            from = i + query.length
        }
    }
}

@Composable
private fun InputBar(actions: BruceActions) {
    var line by remember { mutableStateOf("") }
    fun submit() {
        actions.onSend(line)
        line = ""
    }
    Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
        IconButton(onClick = { actions.onHistory(true)?.let { line = it } }) {
            Icon(Icons.Outlined.KeyboardArrowUp, contentDescription = stringResource(R.string.bruce_history_previous))
        }
        IconButton(onClick = { actions.onHistory(false)?.let { line = it } }) {
            Icon(Icons.Outlined.KeyboardArrowDown, contentDescription = stringResource(R.string.bruce_history_next))
        }
        OutlinedTextField(
            value = line,
            onValueChange = { line = it.replace("\n", "") },
            placeholder = { Text(stringResource(R.string.bruce_input)) },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, autoCorrectEnabled = false, imeAction = ImeAction.Send),
            keyboardActions = KeyboardActions(onSend = { submit() }),
            modifier = Modifier.weight(1f),
        )
        IconButton(onClick = { submit() }) {
            Icon(Icons.AutoMirrored.Outlined.Send, contentDescription = stringResource(R.string.bruce_send))
        }
    }
}

@Composable
internal fun UsbSerialDevice.label(): String =
    listOfNotNull(manufacturerName, productName).joinToString(" ").ifBlank { stringResource(R.string.bruce_device_unnamed) }

@Composable
private fun describeBruce(error: Throwable): String = when (error) {
    is UsbPermissionDeniedException -> stringResource(R.string.bruce_error_permission)
    is UsbDeviceGoneException -> stringResource(R.string.bruce_error_gone)
    is UnsupportedUsbDeviceException -> stringResource(R.string.bruce_error_unsupported)
    else -> stringResource(R.string.bruce_error_other, error.javaClass.simpleName, error.message.orEmpty())
}
