// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.wgnetaudit.core.model.network.NetworkState
import com.wgnetaudit.interact.wol.WakeOnLan
import com.wgnetaudit.net.platform.NetworkInfoSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import javax.inject.Inject

/** Resultado de enviar Wake-on-LAN (FR-INT-22). */
enum class WakeResult { SENT, INVALID_MAC, NO_WIFI, FAILED }

/** Envía el paquete mágico por la Wi-Fi actual. */
class WakeOnLanSender(private val subnet: suspend () -> com.wgnetaudit.core.common.net.Ipv4Cidr?, private val send: (String, com.wgnetaudit.core.common.net.Ipv4Cidr) -> Unit) {

    @Inject
    constructor(networkInfoSource: NetworkInfoSource) : this(
        subnet = {
            withTimeoutOrNull(SUBNET_TIMEOUT_MS) { networkInfoSource.observe().first { it is NetworkState.Wifi } as NetworkState.Wifi }?.link?.subnet
        },
        send = { mac, net -> WakeOnLan.wake(mac, net) },
    )

    suspend fun wake(text: String): WakeResult {
        val mac = WakeOnLan.parseMac(text) ?: return WakeResult.INVALID_MAC
        val net = subnet() ?: return WakeResult.NO_WIFI
        return withContext(Dispatchers.IO) {
            try {
                send(mac, net)
                WakeResult.SENT
            } catch (_: IOException) {
                WakeResult.FAILED
            } catch (_: IllegalArgumentException) {
                WakeResult.NO_WIFI
            }
        }
    }

    private companion object {
        const val SUBNET_TIMEOUT_MS = 3_000L
    }
}

@Composable
internal fun wakeResultText(result: WakeResult): String = stringResource(
    when (result) {
        WakeResult.SENT -> R.string.wol_sent
        WakeResult.INVALID_MAC -> R.string.wol_invalid_mac
        WakeResult.NO_WIFI -> R.string.wol_no_wifi
        WakeResult.FAILED -> R.string.wol_failed
    },
)

/** Diálogo para encender un equipo: la MAC se puede escribir o corregir (FR-INT-22). */
@Composable
internal fun WakeOnLanDialog(name: String, initialMac: String?, onDismiss: () -> Unit, onWake: (String) -> Unit) {
    var mac by remember { mutableStateOf(initialMac.orEmpty()) }
    val valid = WakeOnLan.parseMac(mac) != null
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.wol_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.wol_body, name))
                OutlinedTextField(
                    value = mac,
                    onValueChange = { mac = it.take(MAX_MAC_INPUT) },
                    label = { Text(stringResource(R.string.wol_mac)) },
                    singleLine = true,
                    isError = mac.isNotBlank() && !valid,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(stringResource(R.string.wol_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        confirmButton = { TextButton(onClick = { onWake(mac) }, enabled = valid) { Text(stringResource(R.string.wol_send)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.finding_accept_cancel)) } },
    )
}

private const val MAX_MAC_INPUT = 20
