// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.scan.findings

import androidx.annotation.StringRes
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Report
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import com.wgnetaudit.core.model.audit.Finding
import com.wgnetaudit.core.model.audit.FindingSeverity
import com.wgnetaudit.core.model.audit.Grade
import com.wgnetaudit.feature.scan.R
import com.wgnetaudit.intel.rules.RuleIds

/** Textos de una regla en recursos (FR-UX-03): título, qué significa, impacto y solución. */
internal data class RuleText(
    @param:StringRes val title: Int,
    @param:StringRes val what: Int,
    @param:StringRes val impact: Int,
    @param:StringRes val fix: Int,
)

/** Mapa explícito regla → textos: sin búsquedas de recursos por nombre. */
internal val RULE_TEXTS: Map<String, RuleText> = mapOf(
    RuleIds.WIFI_OPEN to RuleText(R.string.rule_wifi_open_title, R.string.rule_wifi_open_what, R.string.rule_wifi_open_impact, R.string.rule_wifi_open_fix),
    RuleIds.WIFI_WEP to RuleText(R.string.rule_wifi_wep_title, R.string.rule_wifi_wep_what, R.string.rule_wifi_wep_impact, R.string.rule_wifi_wep_fix),
    RuleIds.WIFI_TKIP to RuleText(R.string.rule_wifi_tkip_title, R.string.rule_wifi_tkip_what, R.string.rule_wifi_tkip_impact, R.string.rule_wifi_tkip_fix),
    RuleIds.WIFI_WPS to RuleText(R.string.rule_wifi_wps_title, R.string.rule_wifi_wps_what, R.string.rule_wifi_wps_impact, R.string.rule_wifi_wps_fix),
    RuleIds.WIFI_TRANSITION to RuleText(R.string.rule_wifi_transition_title, R.string.rule_wifi_transition_what, R.string.rule_wifi_transition_impact, R.string.rule_wifi_transition_fix),
    RuleIds.WIFI_TWIN to RuleText(R.string.rule_wifi_twin_title, R.string.rule_wifi_twin_what, R.string.rule_wifi_twin_impact, R.string.rule_wifi_twin_fix),
    RuleIds.ROUTER_HTTP_ADMIN to RuleText(R.string.rule_router_http_admin_title, R.string.rule_router_http_admin_what, R.string.rule_router_http_admin_impact, R.string.rule_router_http_admin_fix),
    RuleIds.UPNP_IGD to RuleText(R.string.rule_upnp_igd_title, R.string.rule_upnp_igd_what, R.string.rule_upnp_igd_impact, R.string.rule_upnp_igd_fix),
    RuleIds.DNS_UNKNOWN to RuleText(R.string.rule_dns_unknown_title, R.string.rule_dns_unknown_what, R.string.rule_dns_unknown_impact, R.string.rule_dns_unknown_fix),
    RuleIds.SVC_TELNET to RuleText(R.string.rule_svc_telnet_title, R.string.rule_svc_telnet_what, R.string.rule_svc_telnet_impact, R.string.rule_svc_telnet_fix),
    RuleIds.SVC_FTP to RuleText(R.string.rule_svc_ftp_title, R.string.rule_svc_ftp_what, R.string.rule_svc_ftp_impact, R.string.rule_svc_ftp_fix),
    RuleIds.SVC_SMBV1 to RuleText(R.string.rule_svc_smbv1_title, R.string.rule_svc_smbv1_what, R.string.rule_svc_smbv1_impact, R.string.rule_svc_smbv1_fix),
    RuleIds.SVC_SMB_EXPOSED to RuleText(R.string.rule_svc_smb_exposed_title, R.string.rule_svc_smb_exposed_what, R.string.rule_svc_smb_exposed_impact, R.string.rule_svc_smb_exposed_fix),
    RuleIds.SVC_RDP to RuleText(R.string.rule_svc_rdp_title, R.string.rule_svc_rdp_what, R.string.rule_svc_rdp_impact, R.string.rule_svc_rdp_fix),
    RuleIds.SVC_VNC to RuleText(R.string.rule_svc_vnc_title, R.string.rule_svc_vnc_what, R.string.rule_svc_vnc_impact, R.string.rule_svc_vnc_fix),
    RuleIds.SVC_VNC_NOAUTH to RuleText(R.string.rule_svc_vnc_noauth_title, R.string.rule_svc_vnc_noauth_what, R.string.rule_svc_vnc_noauth_impact, R.string.rule_svc_vnc_noauth_fix),
    RuleIds.SVC_DB_EXPOSED to RuleText(R.string.rule_svc_db_exposed_title, R.string.rule_svc_db_exposed_what, R.string.rule_svc_db_exposed_impact, R.string.rule_svc_db_exposed_fix),
    RuleIds.SVC_REDIS_NOAUTH to RuleText(R.string.rule_svc_redis_noauth_title, R.string.rule_svc_redis_noauth_what, R.string.rule_svc_redis_noauth_impact, R.string.rule_svc_redis_noauth_fix),
    RuleIds.UPNP_PORT_EXPOSED to RuleText(R.string.rule_upnp_port_exposed_title, R.string.rule_upnp_port_exposed_what, R.string.rule_upnp_port_exposed_impact, R.string.rule_upnp_port_exposed_fix),
    RuleIds.UPNP_MAPPINGS to RuleText(R.string.rule_upnp_mappings_title, R.string.rule_upnp_mappings_what, R.string.rule_upnp_mappings_impact, R.string.rule_upnp_mappings_fix),
    RuleIds.IOT_SHELLY_NOAUTH to RuleText(R.string.rule_iot_shelly_noauth_title, R.string.rule_iot_shelly_noauth_what, R.string.rule_iot_shelly_noauth_impact, R.string.rule_iot_shelly_noauth_fix),
    RuleIds.IOT_ESPHOME_PLAIN to RuleText(R.string.rule_iot_esphome_plain_title, R.string.rule_iot_esphome_plain_what, R.string.rule_iot_esphome_plain_impact, R.string.rule_iot_esphome_plain_fix),
    RuleIds.CAM_ONVIF_OPEN to RuleText(R.string.rule_cam_onvif_open_title, R.string.rule_cam_onvif_open_what, R.string.rule_cam_onvif_open_impact, R.string.rule_cam_onvif_open_fix),
    RuleIds.NETBIOS_USERS to RuleText(R.string.rule_netbios_users_title, R.string.rule_netbios_users_what, R.string.rule_netbios_users_impact, R.string.rule_netbios_users_fix),
    RuleIds.WIFI_ISOLATION to RuleText(R.string.rule_wifi_isolation_title, R.string.rule_wifi_isolation_what, R.string.rule_wifi_isolation_impact, R.string.rule_wifi_isolation_fix),
    RuleIds.CAST_INFO to RuleText(R.string.rule_cast_info_title, R.string.rule_cast_info_what, R.string.rule_cast_info_impact, R.string.rule_cast_info_fix),
    RuleIds.PRN_IPP_PLAIN to RuleText(R.string.rule_prn_ipp_plain_title, R.string.rule_prn_ipp_plain_what, R.string.rule_prn_ipp_plain_impact, R.string.rule_prn_ipp_plain_fix),
    RuleIds.DNS_NO_REBIND to RuleText(R.string.rule_dns_no_rebind_title, R.string.rule_dns_no_rebind_what, R.string.rule_dns_no_rebind_impact, R.string.rule_dns_no_rebind_fix),
    RuleIds.DNS_NO_DNSSEC to RuleText(R.string.rule_dns_no_dnssec_title, R.string.rule_dns_no_dnssec_what, R.string.rule_dns_no_dnssec_impact, R.string.rule_dns_no_dnssec_fix),
    RuleIds.NFS_EXPORT_WORLD to RuleText(R.string.rule_nfs_export_world_title, R.string.rule_nfs_export_world_what, R.string.rule_nfs_export_world_impact, R.string.rule_nfs_export_world_fix),
    RuleIds.NFS_EXPORTS to RuleText(R.string.rule_nfs_exports_title, R.string.rule_nfs_exports_what, R.string.rule_nfs_exports_impact, R.string.rule_nfs_exports_fix),
    RuleIds.SVC_MQTT_NOAUTH to RuleText(R.string.rule_svc_mqtt_noauth_title, R.string.rule_svc_mqtt_noauth_what, R.string.rule_svc_mqtt_noauth_impact, R.string.rule_svc_mqtt_noauth_fix),
    RuleIds.SVC_RTSP to RuleText(R.string.rule_svc_rtsp_title, R.string.rule_svc_rtsp_what, R.string.rule_svc_rtsp_impact, R.string.rule_svc_rtsp_fix),
    RuleIds.SVC_SNMP_PUBLIC to RuleText(R.string.rule_svc_snmp_public_title, R.string.rule_svc_snmp_public_what, R.string.rule_svc_snmp_public_impact, R.string.rule_svc_snmp_public_fix),
    RuleIds.SVC_ADB to RuleText(R.string.rule_svc_adb_title, R.string.rule_svc_adb_what, R.string.rule_svc_adb_impact, R.string.rule_svc_adb_fix),
    RuleIds.SVC_DOCKER_API to RuleText(R.string.rule_svc_docker_api_title, R.string.rule_svc_docker_api_what, R.string.rule_svc_docker_api_impact, R.string.rule_svc_docker_api_fix),
    RuleIds.TLS_LEGACY to RuleText(R.string.rule_tls_legacy_title, R.string.rule_tls_legacy_what, R.string.rule_tls_legacy_impact, R.string.rule_tls_legacy_fix),
    RuleIds.TLS_CERT_EXPIRED to RuleText(R.string.rule_tls_cert_expired_title, R.string.rule_tls_cert_expired_what, R.string.rule_tls_cert_expired_impact, R.string.rule_tls_cert_expired_fix),
    RuleIds.TLS_CERT_WEAK to RuleText(R.string.rule_tls_cert_weak_title, R.string.rule_tls_cert_weak_what, R.string.rule_tls_cert_weak_impact, R.string.rule_tls_cert_weak_fix),
    RuleIds.VULN_KEV to RuleText(R.string.rule_vuln_kev_title, R.string.rule_vuln_kev_what, R.string.rule_vuln_kev_impact, R.string.rule_vuln_kev_fix),
    RuleIds.VULN_CVES to RuleText(R.string.rule_vuln_cves_title, R.string.rule_vuln_cves_what, R.string.rule_vuln_cves_impact, R.string.rule_vuln_cves_fix),
    RuleIds.INV_NEW_DEVICE to RuleText(R.string.rule_inv_new_device_title, R.string.rule_inv_new_device_what, R.string.rule_inv_new_device_impact, R.string.rule_inv_new_device_fix),
)

@Composable
internal fun Finding.title(): String = RULE_TEXTS[ruleId]?.let { stringResource(it.title, *args.toTypedArray()) } ?: ruleId

@Composable
internal fun Finding.text(pick: (RuleText) -> Int): String = RULE_TEXTS[ruleId]?.let { stringResource(pick(it), *args.toTypedArray()) }.orEmpty()

internal fun FindingSeverity.icon(): ImageVector = when (this) {
    FindingSeverity.CRITICAL -> Icons.Outlined.Report
    FindingSeverity.HIGH -> Icons.Outlined.ErrorOutline
    FindingSeverity.MEDIUM -> Icons.Outlined.WarningAmber
    FindingSeverity.LOW, FindingSeverity.INFO -> Icons.Outlined.Info
}

@Composable
internal fun FindingSeverity.label(): String = stringResource(
    when (this) {
        FindingSeverity.CRITICAL -> R.string.fsev_critical
        FindingSeverity.HIGH -> R.string.fsev_high
        FindingSeverity.MEDIUM -> R.string.fsev_medium
        FindingSeverity.LOW -> R.string.fsev_low
        FindingSeverity.INFO -> R.string.fsev_info
    },
)

/** Color de apoyo; la gravedad se comunica siempre también con icono y texto (FR-UX-02). */
@Composable
internal fun FindingSeverity.color(): Color = when (this) {
    FindingSeverity.CRITICAL, FindingSeverity.HIGH -> MaterialTheme.colorScheme.error
    FindingSeverity.MEDIUM -> MaterialTheme.colorScheme.tertiary
    FindingSeverity.LOW, FindingSeverity.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
}

@Composable
internal fun Grade.color(): Color = when (this) {
    Grade.A, Grade.B -> MaterialTheme.colorScheme.primary
    Grade.C, Grade.D -> MaterialTheme.colorScheme.tertiary
    Grade.E, Grade.F -> MaterialTheme.colorScheme.error
}
