// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Badge
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.DataObject
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wgnetaudit.core.ui.component.InfoRow
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.core.ui.component.SectionCard
import com.wgnetaudit.interact.iot.DeviceInfoReport
import com.wgnetaudit.interact.iot.EsphomeInfo
import com.wgnetaudit.interact.mdns.MdnsReport
import com.wgnetaudit.interact.netbios.NetbiosReport
import com.wgnetaudit.interact.netbios.NetbiosRole

/** Estructura común: errores, progreso, contenido y botón de volver a consultar. */
@Composable
private fun <T> QueryScaffold(
    title: String,
    target: Target,
    state: QueryState<T>,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
    content: LazyListScope.(T) -> Unit,
) {
    ClientScaffold(title, target, onBack, state.busy) {
        state.error?.let { item { ErrorNotice(it) } }
        state.progress?.let { p -> item { LinearProgressIndicator(progress = { p }, modifier = Modifier.fillMaxWidth()) } }
        state.result?.let { content(it) }
        item { OutlinedButton(onClick = onRefresh, enabled = !state.busy) { Text(stringResource(R.string.igd_refresh)) } }
    }
}

// ---------- NetBIOS ----------

@Composable
internal fun NetbiosScreenRoute(onBack: () -> Unit, vm: NetbiosViewModel = hiltViewModel()) {
    val state by vm.state.collectAsStateWithLifecycle()
    NetbiosScreen(vm.target, state, onBack, vm::refresh)
}

@Composable
internal fun NetbiosScreen(target: Target, state: QueryState<NetbiosReport>, onBack: () -> Unit = {}, onRefresh: () -> Unit = {}) {
    QueryScaffold(stringResource(R.string.netbios_title), target, state, onBack, onRefresh) { r ->
        item {
            if (r.users.isNotEmpty()) {
                Notice(NoticeKind.WARNING, Icons.Outlined.WarningAmber, stringResource(R.string.netbios_users_title), stringResource(R.string.netbios_users_body, r.users.joinToString(", ")))
            } else {
                Notice(NoticeKind.INFO, Icons.Outlined.Info, stringResource(R.string.netbios_exposed_title), stringResource(R.string.netbios_exposed_body))
            }
        }
        item {
            SectionCard(stringResource(R.string.netbios_summary), icon = Icons.Outlined.Badge) {
                r.computer?.let { InfoRow(stringResource(R.string.netbios_computer), it, monospace = true) }
                r.workgroup?.let { InfoRow(stringResource(R.string.netbios_workgroup), it, monospace = true) }
                InfoRow(stringResource(R.string.netbios_shares), stringResource(if (r.sharesFiles) R.string.value_yes else R.string.value_no))
                r.mac?.let { InfoRow(stringResource(R.string.netbios_mac), it, monospace = true) }
            }
        }
        item {
            SectionCard(stringResource(R.string.netbios_names), icon = Icons.Outlined.Hub) {
                r.names.forEach { n ->
                    Column(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                        Text("${n.name} ${n.suffixHex}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
                        Text(
                            roleLabel(n.role) + " · " + stringResource(if (n.group) R.string.netbios_group else R.string.netbios_unique),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun roleLabel(role: NetbiosRole): String = stringResource(
    when (role) {
        NetbiosRole.WORKSTATION -> R.string.netbios_role_workstation
        NetbiosRole.DOMAIN -> R.string.netbios_role_domain
        NetbiosRole.MESSENGER -> R.string.netbios_role_messenger
        NetbiosRole.FILE_SERVER -> R.string.netbios_role_file_server
        NetbiosRole.DOMAIN_MASTER_BROWSER -> R.string.netbios_role_domain_master
        NetbiosRole.DOMAIN_CONTROLLERS -> R.string.netbios_role_dc
        NetbiosRole.MASTER_BROWSER -> R.string.netbios_role_master_browser
        NetbiosRole.BROWSER_ELECTION -> R.string.netbios_role_election
        NetbiosRole.OTHER -> R.string.netbios_role_other
    },
)

// ---------- mDNS ----------

@Composable
internal fun MdnsScreenRoute(onBack: () -> Unit, vm: MdnsViewModel = hiltViewModel()) {
    val state by vm.state.collectAsStateWithLifecycle()
    MdnsScreen(vm.target, state, onBack, vm::refresh)
}

@Composable
internal fun MdnsScreen(target: Target, state: QueryState<MdnsReport>, onBack: () -> Unit = {}, onRefresh: () -> Unit = {}) {
    QueryScaffold(stringResource(R.string.mdns_title), target, state, onBack, onRefresh) { r ->
        if (!r.answered) {
            item { Notice(NoticeKind.INFO, Icons.Outlined.Info, stringResource(R.string.mdns_silent_title), stringResource(R.string.mdns_silent_body)) }
        } else {
            item { Text(stringResource(R.string.mdns_intro), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        r.services.forEach { s ->
            item {
                SectionCard(s.instance, icon = Icons.Outlined.Hub) {
                    InfoRow(stringResource(R.string.mdns_type), s.type, monospace = true)
                    s.port?.let { InfoRow(stringResource(R.string.mdns_port), it.toString(), monospace = true) }
                    s.hostname?.let { InfoRow(stringResource(R.string.mdns_host), it, monospace = true) }
                    if (s.addresses.isNotEmpty()) InfoRow(stringResource(R.string.mdns_addresses), s.addresses.joinToString(", "), monospace = true)
                    if (s.txt.isNotEmpty()) {
                        Text(stringResource(R.string.mdns_txt), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        s.txt.forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
        }
        if (r.emptyTypes.isNotEmpty()) {
            item { Text(stringResource(R.string.mdns_empty_types, r.emptyTypes.joinToString(", ")), style = MaterialTheme.typography.bodySmall) }
        }
        if (r.answered && r.services.isEmpty()) item { Text(stringResource(R.string.mdns_none)) }
    }
}

// ---------- Cast y Shelly ----------

@Composable
internal fun CastScreenRoute(onBack: () -> Unit, vm: CastViewModel = hiltViewModel()) {
    val state by vm.state.collectAsStateWithLifecycle()
    CastScreen(vm.target, state, onBack, vm::refresh)
}

@Composable
internal fun CastScreen(target: Target, state: QueryState<DeviceInfoReport>, onBack: () -> Unit = {}, onRefresh: () -> Unit = {}) {
    QueryScaffold(stringResource(R.string.cast_title), target, state, onBack, onRefresh) { r ->
        item { Notice(NoticeKind.WARNING, Icons.Outlined.LockOpen, stringResource(R.string.cast_open_title), stringResource(R.string.cast_open_body)) }
        infoCards(r)
    }
}

@Composable
internal fun ShellyScreenRoute(onBack: () -> Unit, vm: ShellyViewModel = hiltViewModel()) {
    val state by vm.state.collectAsStateWithLifecycle()
    ShellyScreen(vm.target, state, onBack, vm::refresh)
}

@Composable
internal fun ShellyScreen(target: Target, state: QueryState<DeviceInfoReport>, onBack: () -> Unit = {}, onRefresh: () -> Unit = {}) {
    QueryScaffold(stringResource(R.string.shelly_title), target, state, onBack, onRefresh) { r ->
        when (r.authDisabled) {
            true -> item { Notice(NoticeKind.WARNING, Icons.Outlined.LockOpen, stringResource(R.string.shelly_noauth_title), stringResource(R.string.shelly_noauth_body)) }
            false -> item { Notice(NoticeKind.INFO, Icons.Outlined.CheckCircle, stringResource(R.string.shelly_auth_title), stringResource(R.string.shelly_auth_body)) }
            null -> Unit
        }
        infoCards(r)
        r.status?.let { status ->
            item {
                SectionCard(stringResource(R.string.shelly_status), icon = Icons.Outlined.Info) {
                    status.forEach { (k, v) -> InfoRow(k, v, monospace = true) }
                }
            }
        }
        if (r.statusProtected) item { Text(stringResource(R.string.shelly_status_protected), style = MaterialTheme.typography.bodySmall) }
    }
}

private fun LazyListScope.infoCards(r: DeviceInfoReport) {
    item {
        SectionCard(stringResource(R.string.info_device), icon = Icons.Outlined.Badge) {
            r.highlights.forEach { (k, v) -> InfoRow(keyLabel(k), v, monospace = k in MONO_KEYS) }
        }
    }
    item {
        SectionCard(stringResource(R.string.info_all), icon = Icons.Outlined.DataObject) {
            Text(r.url, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            r.raw.forEach { (k, v) -> InfoRow(k, v, monospace = true) }
        }
    }
}

private val MONO_KEYS = setOf("mac", "ip", "bssid", "id", "build", "firmware", "pin")

@Composable
private fun keyLabel(key: String): String = when (key) {
    "name" -> stringResource(R.string.info_key_name)
    "manufacturer" -> stringResource(R.string.info_key_manufacturer)
    "model" -> stringResource(R.string.info_key_model)
    "product" -> stringResource(R.string.info_key_product)
    "firmware" -> stringResource(R.string.info_key_firmware)
    "build" -> stringResource(R.string.info_key_build)
    "mac" -> stringResource(R.string.info_key_mac)
    "ip" -> stringResource(R.string.info_key_ip)
    "ssid" -> stringResource(R.string.info_key_ssid)
    "bssid" -> stringResource(R.string.info_key_bssid)
    "signal" -> stringResource(R.string.info_key_signal)
    "uptime" -> stringResource(R.string.info_key_uptime)
    "timezone" -> stringResource(R.string.info_key_timezone)
    "locale" -> stringResource(R.string.info_key_locale)
    "pin" -> stringResource(R.string.info_key_pin)
    "id" -> stringResource(R.string.info_key_id)
    "generation" -> stringResource(R.string.info_key_generation)
    else -> key
}

// ---------- ESPHome ----------

@Composable
internal fun EsphomeScreenRoute(onBack: () -> Unit, vm: EsphomeViewModel = hiltViewModel()) {
    val state by vm.state.collectAsStateWithLifecycle()
    EsphomeScreen(vm.target, state, onBack, vm::refresh)
}

@Composable
internal fun EsphomeScreen(target: Target, state: QueryState<EsphomeInfo>, onBack: () -> Unit = {}, onRefresh: () -> Unit = {}) {
    QueryScaffold(stringResource(R.string.esphome_title), target, state, onBack, onRefresh) { r ->
        if (r.encrypted) {
            item { Notice(NoticeKind.INFO, Icons.Outlined.CheckCircle, stringResource(R.string.esphome_encrypted_title), stringResource(R.string.esphome_encrypted_body)) }
            return@QueryScaffold
        }
        item { Notice(NoticeKind.WARNING, Icons.Outlined.LockOpen, stringResource(R.string.esphome_plain_title), stringResource(R.string.esphome_plain_body)) }
        item {
            SectionCard(stringResource(R.string.info_device), icon = Icons.Outlined.Badge) {
                listOfNotNull(
                    r.friendlyName?.let { R.string.info_key_name to it },
                    r.name?.let { R.string.esphome_node to it },
                    r.manufacturer?.let { R.string.info_key_manufacturer to it },
                    r.model?.let { R.string.info_key_model to it },
                    r.esphomeVersion?.let { R.string.esphome_version to it },
                    r.compilationTime?.let { R.string.esphome_compiled to it },
                    r.projectName?.let { R.string.esphome_project to listOfNotNull(it, r.projectVersion).joinToString(" ") },
                    r.mac?.let { R.string.info_key_mac to it },
                    r.suggestedArea?.let { R.string.esphome_area to it },
                    r.webserverPort?.let { R.string.esphome_web to it.toString() },
                    r.apiVersion?.let { R.string.esphome_api to it },
                ).forEach { (label, value) -> InfoRow(stringResource(label), value) }
                r.usesPassword?.let { InfoRow(stringResource(R.string.esphome_password), stringResource(if (it) R.string.value_yes else R.string.value_no)) }
            }
        }
    }
}
