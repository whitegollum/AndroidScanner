// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.interact.ProtocolException
import com.wgnetaudit.interact.ftp.FtpCommandException
import com.wgnetaudit.interact.mqtt.MqttRefusedException
import com.wgnetaudit.interact.onvif.OnvifFaultException
import com.wgnetaudit.interact.onvif.OnvifNotFoundException
import com.wgnetaudit.interact.upnp.UpnpFaultException
import com.wgnetaudit.interact.snmp.SnmpErrorException
import com.wgnetaudit.interact.snmp.SnmpTimeoutException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException

/** Estructura común de las pantallas de cliente: barra con título y destino, progreso y lista. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ClientScaffold(
    title: String,
    target: Target,
    onBack: () -> Unit,
    busy: Boolean,
    content: LazyListScope.() -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(title)
                        Text(target.toString(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.interact_back))
                    }
                },
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                content = content,
            )
        }
    }
}

@Composable
internal fun ErrorNotice(error: Throwable) {
    Notice(NoticeKind.BLOCKING, Icons.Outlined.ErrorOutline, stringResource(R.string.interact_error_title), describe(error))
}

/** Mensaje comprensible para los fallos habituales de red y de protocolo. */
@Composable
internal fun describe(error: Throwable): String = when (error) {
    is SocketTimeoutException -> stringResource(R.string.interact_error_timeout)
    is ConnectException -> stringResource(R.string.interact_error_refused)
    is NoRouteToHostException -> stringResource(R.string.interact_error_unreachable)
    is SnmpTimeoutException -> stringResource(R.string.snmp_error_timeout)
    is SnmpErrorException -> stringResource(R.string.snmp_error_status, error.status)
    is FtpCommandException -> stringResource(R.string.ftp_error_reply, error.reply.code, error.reply.text.take(MAX_ERROR))
    is MqttRefusedException -> stringResource(if (error.notAuthorized) R.string.mqtt_error_auth else R.string.mqtt_error_refused, error.code)
    is OnvifNotFoundException -> stringResource(R.string.onvif_error_not_found)
    is OnvifFaultException -> if (error.notAuthorized) {
        stringResource(R.string.onvif_error_auth)
    } else {
        stringResource(R.string.onvif_error_fault, error.subcode ?: error.status.toString(), error.reason.orEmpty().take(MAX_ERROR))
    }
    is UpnpFaultException -> stringResource(R.string.igd_error_fault, error.code ?: 0, error.description.orEmpty().take(MAX_ERROR))
    is ProtocolException -> stringResource(R.string.interact_error_protocol, error.message.orEmpty())
    is IllegalArgumentException -> error.message.orEmpty()
    else -> stringResource(R.string.interact_error_other, error.javaClass.simpleName, error.message.orEmpty().take(MAX_ERROR))
}

private const val MAX_ERROR = 200
