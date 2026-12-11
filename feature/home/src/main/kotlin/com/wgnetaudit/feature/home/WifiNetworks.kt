// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.home

import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiNetworkSuggestion
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.RequiresApi
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Wifi
import androidx.compose.material.icons.outlined.WifiFind
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.wgnetaudit.core.model.audit.AccessPoint
import com.wgnetaudit.core.model.network.NetworkState
import com.wgnetaudit.core.model.network.WifiBand
import com.wgnetaudit.core.model.network.WifiSecurity
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.net.platform.LocationAccess
import com.wgnetaudit.net.platform.NearbyWifiSource
import com.wgnetaudit.net.platform.NetworkInfoSource
import com.wgnetaudit.net.platform.WifiRefreshResult
import com.wgnetaudit.net.platform.WifiScanSource
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import javax.inject.Inject

@Serializable
data object WifiNetworksRoute

/** Estado de la pantalla de redes cercanas (FR-WIFI-07). */
data class WifiNetworksState(
    val networks: List<NearbyNetwork> = emptyList(),
    val loading: Boolean = true,
    val refreshing: Boolean = false,
    /** El sistema no dio resultados: falta permiso, la ubicación está apagada o la Wi-Fi desactivada. */
    val unavailable: Boolean = false,
    /** El último escaneo pedido no se hizo (límite de PLT-07). */
    val throttled: Boolean = false,
    /** Ocupación de canales (FR-WIFI-08); nula sin resultados. */
    val channels: ChannelReport? = null,
)

private data class ScanData(val accessPoints: List<AccessPoint>?, val loading: Boolean, val refreshing: Boolean, val throttled: Boolean)

@HiltViewModel
class WifiNetworksViewModel(
    networkInfoSource: NetworkInfoSource,
    private val readCache: suspend () -> List<AccessPoint>?,
    private val requestScan: suspend () -> WifiRefreshResult,
    private val savedSsids: () -> Set<String>,
    savedInApp: StateFlow<Set<String>>,
    private val markSaved: (String) -> Unit,
) : ViewModel() {

    @Inject
    constructor(networkInfoSource: NetworkInfoSource, cache: WifiScanSource, nearby: NearbyWifiSource) :
        this(networkInfoSource, cache::accessPoints, { nearby.refresh() }, nearby::savedSsids, nearby.savedInApp, nearby::markSaved)

    private val scan = MutableStateFlow(ScanData(null, loading = true, refreshing = false, throttled = false))

    val state: StateFlow<WifiNetworksState> = combine(
        networkInfoSource.observe().onStart { emit(NetworkState.Disconnected) },
        scan,
        savedInApp,
    ) { net, data, _ ->
        val wifi = (net as? NetworkState.Wifi)?.wifi
        val aps = data.accessPoints.orEmpty()
        val own = aps.filter { ap ->
            (wifi?.ssid != null && ap.ssid == wifi.ssid) || (wifi?.bssid != null && ap.bssid.equals(wifi.bssid, ignoreCase = true))
        }.map { it.bssid }.toSet()
        WifiNetworksState(
            networks = NearbyNetworks.group(data.accessPoints.orEmpty(), wifi?.ssid, wifi?.bssid, savedSsids()),
            loading = data.loading,
            refreshing = data.refreshing,
            unavailable = !data.loading && data.accessPoints == null,
            throttled = data.throttled,
            channels = data.accessPoints?.let { ChannelMap.build(it, own, wifi?.frequencyMhz) },
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), WifiNetworksState())

    init {
        reload()
    }

    /** Vuelve a leer la caché del sistema (al entrar o tras conceder permisos). */
    fun reload() {
        viewModelScope.launch {
            val aps = readCache()
            scan.value = scan.value.copy(accessPoints = aps, loading = false)
        }
    }

    /** Pide un escaneo nuevo; si el sistema lo rechaza, se queda con la caché (PLT-07). */
    fun refresh() {
        if (scan.value.refreshing) return
        scan.value = scan.value.copy(refreshing = true)
        viewModelScope.launch {
            val result = requestScan()
            val aps = readCache()
            scan.value = ScanData(aps, loading = false, refreshing = false, throttled = result == WifiRefreshResult.THROTTLED)
        }
    }

    fun onSaved(ssid: String) = markSaved(ssid)

    private companion object {
        const val STOP_TIMEOUT_MS = 5_000L
    }
}

/** Android 13+ pide "dispositivos Wi-Fi cercanos"; antes, ubicación precisa. */
internal fun needsWifiScanPermission(context: Context): Boolean {
    val permission = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        android.Manifest.permission.NEARBY_WIFI_DEVICES
    } else {
        android.Manifest.permission.ACCESS_FINE_LOCATION
    }
    return androidx.core.content.ContextCompat.checkSelfPermission(context, permission) != android.content.pm.PackageManager.PERMISSION_GRANTED
}

/** Acciones de la pantalla, agrupadas para las pruebas. */
internal data class WifiNetworksActions(
    val onBack: () -> Unit = {},
    val onRefresh: () -> Unit = {},
    val onRequestPermission: () -> Unit = {},
    val onOpenPanel: () -> Unit = {},
    /** Propone la red al sistema; [password] es nulo en redes sin contraseña. */
    val onSuggest: (NearbyNetwork, String?) -> Unit = { _, _ -> },
)

@Composable
internal fun WifiNetworksRoute(onBack: () -> Unit, viewModel: WifiNetworksViewModel = hiltViewModel()) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var needsPermission by remember { mutableStateOf(needsWifiScanPermission(context)) }
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var pendingSsid by remember { mutableStateOf<String?>(null) }

    LifecycleResumeEffect(Unit) {
        needsPermission = needsWifiScanPermission(context)
        onPauseOrDispose { }
    }
    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        needsPermission = needsWifiScanPermission(context)
        viewModel.reload()
    }
    val savedMessage = stringResource(R.string.wifi_saved)
    val notSavedMessage = stringResource(R.string.wifi_not_saved)
    val panelAction = stringResource(R.string.wifi_open_panel)
    val addLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val ssid = pendingSsid
        pendingSsid = null
        val saved = result.resultCode == Activity.RESULT_OK && WifiConnect.wasSaved(result.data)
        if (saved && ssid != null) viewModel.onSaved(ssid)
        scope.launch {
            val r = snackbar.showSnackbar(if (saved) savedMessage else notSavedMessage, actionLabel = panelAction, duration = SnackbarDuration.Long)
            if (r == SnackbarResult.ActionPerformed) WifiConnect.openPanel(context)
        }
    }

    WifiNetworksScreen(
        state = state,
        needsPermission = needsPermission,
        snackbar = snackbar,
        actions = WifiNetworksActions(
            onBack = onBack,
            onRefresh = viewModel::refresh,
            onRequestPermission = { permissionLauncher.launch(LocationAccess.REQUIRED_PERMISSIONS) },
            onOpenPanel = { WifiConnect.openPanel(context) },
            onSuggest = { network, password ->
                val ssid = network.ssid
                if (ssid == null || Build.VERSION.SDK_INT < NearbyNetworks.ADD_NETWORKS_API) {
                    WifiConnect.openPanel(context)
                } else {
                    pendingSsid = ssid
                    try {
                        addLauncher.launch(WifiConnect.addNetworkIntent(ssid, network.security, password))
                    } catch (_: ActivityNotFoundException) {
                        pendingSsid = null
                        WifiConnect.openPanel(context)
                    }
                }
            },
        ),
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun WifiNetworksScreen(
    state: WifiNetworksState,
    needsPermission: Boolean,
    actions: WifiNetworksActions,
    snackbar: SnackbarHostState = remember { SnackbarHostState() },
    sdkInt: Int = Build.VERSION.SDK_INT,
) {
    var passwordFor by remember { mutableStateOf<NearbyNetwork?>(null) }
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var openWarningFor by remember { mutableStateOf<NearbyNetwork?>(null) }

    fun connect(network: NearbyNetwork) {
        when (NearbyNetworks.connectMethod(network, sdkInt)) {
            ConnectMethod.NONE -> Unit
            ConnectMethod.SYSTEM_PANEL -> actions.onOpenPanel()
            ConnectMethod.SUGGEST_OPEN -> if (network.security == WifiSecurity.OPEN) openWarningFor = network else actions.onSuggest(network, null)
            ConnectMethod.SUGGEST_PASSWORD -> passwordFor = network
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.wifi_title)) },
                navigationIcon = {
                    IconButton(onClick = actions.onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.segments_back))
                    }
                },
                actions = {
                    IconButton(onClick = actions.onRefresh, enabled = !state.refreshing) {
                        Icon(Icons.Outlined.Refresh, contentDescription = stringResource(R.string.wifi_refresh))
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            if (state.refreshing || state.loading) LinearProgressIndicator(Modifier.fillMaxWidth())
            PrimaryTabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text(stringResource(R.string.wifi_tab_networks)) })
                Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text(stringResource(R.string.wifi_tab_channels)) })
            }
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (needsPermission) {
                    item {
                        Notice(
                            kind = NoticeKind.INFO,
                            icon = Icons.Outlined.WifiFind,
                            title = stringResource(R.string.wifi_permission_title),
                            body = stringResource(R.string.wifi_permission_body),
                            action = { TextButton(onClick = actions.onRequestPermission) { Text(stringResource(R.string.location_permission_action)) } },
                        )
                    }
                }
                if (state.throttled) {
                    item {
                        Notice(
                            kind = NoticeKind.INFO,
                            icon = Icons.Outlined.Refresh,
                            title = stringResource(R.string.wifi_throttled_title),
                            body = stringResource(R.string.wifi_throttled_body),
                        )
                    }
                }
                if (tab == 1) {
                    if (!state.loading) channelMapItems(state.channels)
                    return@LazyColumn
                }
                item { Legend() }
                if (!state.loading && state.networks.isEmpty()) {
                    item {
                        Text(
                            stringResource(if (state.unavailable) R.string.wifi_unavailable else R.string.wifi_empty),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
                items(state.networks, key = { it.key }) { network ->
                    NetworkRow(network, NearbyNetworks.connectMethod(network, sdkInt)) { connect(network) }
                }
                item {
                    Text(
                        stringResource(R.string.wifi_saved_limitation),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 8.dp),
                    )
                }
            }
        }
    }

    passwordFor?.let { network ->
        PasswordDialog(
            network = network,
            onDismiss = { passwordFor = null },
            onConfirm = { password ->
                passwordFor = null
                actions.onSuggest(network, password)
            },
        )
    }
    openWarningFor?.let { network ->
        AlertDialog(
            onDismissRequest = { openWarningFor = null },
            title = { Text(stringResource(R.string.wifi_open_warning_title)) },
            text = { Text(stringResource(R.string.wifi_open_warning_body, network.ssid.orEmpty())) },
            confirmButton = {
                TextButton(onClick = {
                    openWarningFor = null
                    actions.onSuggest(network, null)
                }) { Text(stringResource(R.string.wifi_connect)) }
            },
            dismissButton = { TextButton(onClick = { openWarningFor = null }) { Text(stringResource(R.string.wifi_cancel)) } },
        )
    }
}

@Composable
private fun insecureColor(): Color = MaterialTheme.colorScheme.error

@Composable
private fun savedColor(): Color = MaterialTheme.colorScheme.primary

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Legend() {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        LegendItem(insecureColor(), stringResource(R.string.wifi_legend_open))
        LegendItem(savedColor(), stringResource(R.string.wifi_legend_saved))
    }
}

@Composable
private fun LegendItem(color: Color, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.semantics(mergeDescendants = true) {}) {
        Box(Modifier.size(10.dp).background(color, CircleShape))
        Text(label, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(start = 6.dp))
    }
}

@Composable
private fun NetworkRow(network: NearbyNetwork, method: ConnectMethod, onConnect: () -> Unit) {
    val accent = when {
        network.insecure -> insecureColor()
        network.saved -> savedColor()
        else -> null
    }
    val tags = buildList {
        if (network.connected) add(stringResource(R.string.wifi_tag_connected))
        else if (network.saved) add(stringResource(R.string.wifi_tag_saved))
        if (network.insecure) add(stringResource(if (network.security == WifiSecurity.WEP) R.string.wifi_tag_wep else R.string.wifi_tag_open))
        if (network.wps) add("WPS")
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = if (network.connected) CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer) else CardDefaults.cardColors(),
    ) {
        ListItem(
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            leadingContent = {
                Icon(
                    if (network.insecure) Icons.Outlined.LockOpen else Icons.Outlined.Lock,
                    contentDescription = null,
                    tint = accent ?: MaterialTheme.colorScheme.onSurfaceVariant,
                )
            },
            headlineContent = {
                Text(network.ssid ?: stringResource(R.string.wifi_hidden, network.bssids.first()), color = accent ?: Color.Unspecified)
            },
            supportingContent = {
                Column {
                    if (tags.isNotEmpty()) {
                        Text(tags.joinToString(" · "), style = MaterialTheme.typography.labelMedium, color = accent ?: MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    val bands = network.bands.map { bandName(it) }
                    Text(
                        listOfNotNull(
                            securityName(network.security),
                            bands.joinToString(" + ").ifEmpty { null },
                            stringResource(R.string.value_dbm, network.levelDbm),
                        ).joinToString(" · "),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (network.apCount > 1) {
                        Text(pluralStringResource(R.plurals.wifi_access_points, network.apCount, network.apCount), style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            trailingContent = {
                if (method != ConnectMethod.NONE) {
                    TextButton(onClick = onConnect) { Text(stringResource(R.string.wifi_connect)) }
                }
            },
        )
    }
}

@Composable
private fun PasswordDialog(network: NearbyNetwork, onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    // La contraseña solo vive en este estado y se entrega al sistema; la app no la guarda (FR-WIFI-07).
    var password by remember { mutableStateOf("") }
    val valid = NearbyNetworks.isValidPassphrase(password, network.security)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(network.ssid.orEmpty()) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.wifi_password_body), style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.wifi_password)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                )
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(password) }, enabled = valid) { Text(stringResource(R.string.wifi_connect)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.wifi_cancel)) } },
    )
}

@Composable
private fun bandName(band: WifiBand): String = stringResource(
    when (band) {
        WifiBand.GHZ_2_4 -> R.string.band_2_4
        WifiBand.GHZ_5 -> R.string.band_5
        WifiBand.GHZ_6 -> R.string.band_6
        WifiBand.GHZ_60 -> R.string.band_60
        WifiBand.UNKNOWN -> R.string.value_unknown
    },
)

@Composable
private fun securityName(security: WifiSecurity): String = when (security) {
    WifiSecurity.OPEN -> stringResource(R.string.wifi_security_open)
    WifiSecurity.OWE -> "OWE"
    WifiSecurity.WEP -> "WEP"
    WifiSecurity.WPA_PSK -> "WPA"
    WifiSecurity.WPA2_PSK -> "WPA2"
    WifiSecurity.WPA3_SAE -> "WPA3"
    WifiSecurity.WPA2_WPA3_TRANSITION -> "WPA2/WPA3"
    WifiSecurity.ENTERPRISE -> "WPA2-Enterprise"
    WifiSecurity.WPA3_ENTERPRISE -> "WPA3-Enterprise"
    WifiSecurity.OTHER -> stringResource(R.string.security_other)
    WifiSecurity.UNKNOWN -> stringResource(R.string.value_unknown)
}

/** Intents del sistema para conectar (D-50): la app nunca cambia de red por su cuenta. */
internal object WifiConnect {
    fun openPanel(context: Context) {
        val panel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) Intent(Settings.Panel.ACTION_WIFI) else Intent(Settings.ACTION_WIFI_SETTINGS)
        try {
            context.startActivity(panel.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (_: ActivityNotFoundException) {
            context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }

    @RequiresApi(Build.VERSION_CODES.R)
    fun addNetworkIntent(ssid: String, security: WifiSecurity, password: String?): Intent {
        val builder = WifiNetworkSuggestion.Builder().setSsid(ssid)
        when {
            security == WifiSecurity.OWE -> builder.setIsEnhancedOpen(true)
            password == null -> Unit
            security == WifiSecurity.WPA3_SAE -> builder.setWpa3Passphrase(password)
            else -> builder.setWpa2Passphrase(password)
        }
        return Intent(Settings.ACTION_WIFI_ADD_NETWORKS)
            .putParcelableArrayListExtra(Settings.EXTRA_WIFI_NETWORK_LIST, arrayListOf(builder.build()))
    }

    /** Algunos sistemas devuelven `RESULT_OK` sin la lista de resultados: se da por guardada. */
    fun wasSaved(data: Intent?): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return true
        val results = data?.getIntegerArrayListExtra(Settings.EXTRA_WIFI_NETWORK_RESULT_LIST) ?: return true
        return results.any { it == Settings.ADD_WIFI_RESULT_SUCCESS || it == Settings.ADD_WIFI_RESULT_ALREADY_EXISTS }
    }
}
