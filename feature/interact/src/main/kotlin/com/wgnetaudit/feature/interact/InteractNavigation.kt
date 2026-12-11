// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.interact

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.core.net.toUri
import androidx.lifecycle.SavedStateHandle
import androidx.navigation.NavGraphBuilder
import androidx.navigation.compose.composable
import androidx.navigation.toRoute
import com.wgnetaudit.core.common.net.Ipv4Address
import com.wgnetaudit.interact.Interaction
import com.wgnetaudit.interact.InteractionKind
import kotlinx.serialization.Serializable

@Serializable
data class FtpRoute(val ip: String, val port: Int)

/** Carpetas compartidas por SMB (FR-INT-23). */
@Serializable
data class SmbRoute(val ip: String, val port: Int)

/** Ejecución remota de administración, desde una sesión SMB de admin sobre Windows (FR-INT-24). */
@Serializable
data class RemoteExecRoute(val ip: String, val port: Int)

/** [path] llega rellena cuando se abre desde ONVIF con la URL real de un perfil (FR-INT-09). */
@Serializable
data class RtspRoute(val ip: String, val port: Int, val path: String? = null)

@Serializable
data class SnmpRoute(val ip: String, val port: Int)

@Serializable
data class MqttRoute(val ip: String, val port: Int)

@Serializable
data class IgdRoute(val ip: String, val port: Int)

@Serializable
data class OnvifRoute(val ip: String, val port: Int)

/** Destino de un cliente: host y puerto validados (FR-INT-06). */
data class Target(val host: Ipv4Address, val port: Int) {
    override fun toString() = "$host:$port"
}

internal inline fun <reified T : Any> SavedStateHandle.target(ip: (T) -> String, port: (T) -> Int): Target {
    val route = toRoute<T>()
    return Target(Ipv4Address.parse(ip(route)), port(route))
}

/** Ruta de la pantalla del cliente; nula para la web, que se abre fuera de la app (FR-INT-02). */
fun Interaction.route(): Any? = when (kind) {
    InteractionKind.WEB -> null
    InteractionKind.FTP -> FtpRoute(host.toString(), port)
    InteractionKind.RTSP -> RtspRoute(host.toString(), port)
    InteractionKind.SNMP -> SnmpRoute(host.toString(), port)
    InteractionKind.MQTT -> MqttRoute(host.toString(), port)
    InteractionKind.UPNP_IGD -> IgdRoute(host.toString(), port)
    InteractionKind.ONVIF -> OnvifRoute(host.toString(), port)
    InteractionKind.NETBIOS -> NetbiosRoute(host.toString(), port)
    InteractionKind.MDNS -> MdnsRoute(host.toString(), port, hints)
    InteractionKind.CAST -> CastRoute(host.toString(), port)
    InteractionKind.SHELLY -> ShellyRoute(host.toString(), port)
    InteractionKind.ESPHOME -> EsphomeRoute(host.toString(), port)
    InteractionKind.TELNET -> TerminalRoute(host.toString(), port, TerminalProtocol.TELNET.name)
    InteractionKind.SSH -> TerminalRoute(host.toString(), port, TerminalProtocol.SSH.name)
    InteractionKind.TCP -> TerminalRoute(host.toString(), port, TerminalProtocol.TCP.name)
    InteractionKind.SMB -> SmbRoute(host.toString(), port)
    // Solo comprobaciones automáticas, sin pantalla (D-53); nunca llegan aquí desde la ficha.
    InteractionKind.IPP, InteractionKind.DNS, InteractionKind.NFS -> null
}

/** Abre una URL en otra app (navegador, reproductor). Si no hay ninguna, avisa y devuelve false. */
fun openExternal(context: Context, url: String, browsable: Boolean = true): Boolean = try {
    val intent = Intent(Intent.ACTION_VIEW, url.toUri()).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    if (browsable) intent.addCategory(Intent.CATEGORY_BROWSABLE)
    context.startActivity(intent)
    true
} catch (_: ActivityNotFoundException) {
    Toast.makeText(context, R.string.interact_no_app, Toast.LENGTH_LONG).show()
    false
}

/** Pantallas de los clientes; [onNavigate] abre otra ruta de este módulo (p. ej. de ONVIF a RTSP). */
fun NavGraphBuilder.interactScreens(onBack: () -> Unit, onNavigate: (Any) -> Unit) {
    composable<FtpRoute> { FtpScreenRoute(onBack) }
    composable<SmbRoute> { SmbScreenRoute(onBack, onNavigate) }
    composable<RemoteExecRoute> { RemoteExecScreenRoute(onBack) }
    composable<RtspRoute> { RtspScreenRoute(onBack) }
    composable<SnmpRoute> { SnmpScreenRoute(onBack) }
    composable<MqttRoute> { MqttScreenRoute(onBack) }
    composable<IgdRoute> { IgdScreenRoute(onBack) }
    composable<OnvifRoute> { OnvifScreenRoute(onBack, onNavigate) }
    composable<NetbiosRoute> { NetbiosScreenRoute(onBack) }
    composable<MdnsRoute> { MdnsScreenRoute(onBack) }
    composable<CastRoute> { CastScreenRoute(onBack) }
    composable<ShellyRoute> { ShellyScreenRoute(onBack) }
    composable<EsphomeRoute> { EsphomeScreenRoute(onBack) }
    composable<TerminalRoute> { TerminalScreenRoute(onBack) }
}
