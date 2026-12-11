// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.feature.bruce

import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Construction
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.KeyboardArrowUp
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.DrawStyle
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.material.icons.outlined.PauseCircle
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import com.wgnetaudit.core.ui.component.Notice
import com.wgnetaudit.core.ui.component.NoticeKind
import com.wgnetaudit.interact.bruce.MirrorOp
import com.wgnetaudit.interact.bruce.NavKey
import com.wgnetaudit.interact.bruce.ScreenInfo
import com.wgnetaudit.interact.bruce.TextAlign
import com.wgnetaudit.interact.bruce.rgb565ToArgb

/** Réplica de la pantalla del dispositivo con sus botones (SPEC-002 MB-3). */
@Composable
internal fun MirrorView(mirror: MirrorState, actions: BruceActions, dumpEnabled: Boolean = false) {
    // Con la foto completa desactivada (firmware que se cuelga con display dump), Actualizar pide confirmación.
    var confirmRefresh by remember { mutableStateOf(false) }
    if (confirmRefresh) {
        AlertDialog(
            onDismissRequest = { confirmRefresh = false },
            icon = { Icon(Icons.Outlined.WarningAmber, contentDescription = null) },
            title = { Text(stringResource(R.string.bruce_refresh_confirm_title)) },
            text = { Text(stringResource(R.string.bruce_refresh_confirm_body)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmRefresh = false
                    actions.onRefreshMirror()
                }) { Text(stringResource(R.string.bruce_refresh_confirm_yes)) }
            },
            dismissButton = { TextButton(onClick = { confirmRefresh = false }) { Text(stringResource(R.string.bruce_cancel)) } },
        )
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        if (mirror.held) {
            Notice(
                NoticeKind.WARNING,
                Icons.Outlined.PauseCircle,
                stringResource(R.string.bruce_mirror_held_title),
                stringResource(R.string.bruce_mirror_held_body),
                Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { actions.onResumeMirror(false) }) { Text(stringResource(R.string.bruce_mirror_resume_no_dump)) }
                OutlinedButton(onClick = { actions.onResumeMirror(true) }) { Text(stringResource(R.string.bruce_mirror_resume)) }
            }
        }
        val info = mirror.info
        if (info == null || info.width <= 0 || info.height <= 0) {
            // En pausa no se espera nada: solo se muestran los botones de reanudar.
            if (!mirror.held) WaitingForScreen()
        } else {
            val description = stringResource(R.string.bruce_mirror_description, info.width, info.height)
            Surface(color = Color.Black, shape = MaterialTheme.shapes.small) {
                MirrorCanvas(info, mirror.ops, mirror.version, Modifier.fillMaxWidth().aspectRatio(info.width.toFloat() / info.height).semantics { contentDescription = description })
            }
        }
        DevicePad(actions)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { actions.onPress(NavKey.PREV_PAGE, false) }) { Text(stringResource(R.string.bruce_nav_prevpage)) }
            OutlinedButton(onClick = { actions.onPress(NavKey.NEXT_PAGE, false) }) { Text(stringResource(R.string.bruce_nav_nextpage)) }
            FilledTonalButton(onClick = { if (dumpEnabled) actions.onRefreshMirror() else confirmRefresh = true }) {
                Icon(Icons.Outlined.Refresh, contentDescription = null)
                Text(stringResource(R.string.bruce_mirror_refresh), modifier = Modifier.padding(start = 4.dp))
            }
        }
        Text(
            stringResource(if (mirror.streaming) R.string.bruce_mirror_live else R.string.bruce_mirror_stopped),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun WaitingForScreen() {
    Column(Modifier.fillMaxWidth().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        CircularProgressIndicator()
        Text(stringResource(R.string.bruce_mirror_waiting), style = MaterialTheme.typography.bodyMedium)
        Text(
            stringResource(R.string.bruce_mirror_waiting_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** Cruceta: arriba/abajo, anterior/siguiente, Selección en el centro (pulsación larga en Menú) y Atrás. */
@Composable
private fun DevicePad(actions: BruceActions) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(24.dp)) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            PadButton(Icons.Outlined.KeyboardArrowUp, stringResource(R.string.bruce_nav_up)) { actions.onPress(NavKey.UP, false) }
            Row(verticalAlignment = Alignment.CenterVertically) {
                PadButton(Icons.AutoMirrored.Outlined.KeyboardArrowLeft, stringResource(R.string.bruce_nav_prev)) { actions.onPress(NavKey.PREV, false) }
                FilledTonalButton(onClick = { actions.onPress(NavKey.SELECT, false) }, modifier = Modifier.padding(horizontal = 4.dp)) {
                    Text(stringResource(R.string.bruce_nav_select))
                }
                PadButton(Icons.AutoMirrored.Outlined.KeyboardArrowRight, stringResource(R.string.bruce_nav_next)) { actions.onPress(NavKey.NEXT, false) }
            }
            PadButton(Icons.Outlined.KeyboardArrowDown, stringResource(R.string.bruce_nav_down)) { actions.onPress(NavKey.DOWN, false) }
        }
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { actions.onPress(NavKey.ESC, false) }) { Text(stringResource(R.string.bruce_nav_esc)) }
            OutlinedButton(onClick = { actions.onPress(NavKey.SELECT, true) }) { Text(stringResource(R.string.bruce_nav_menu)) }
        }
    }
}

@Composable
private fun PadButton(icon: androidx.compose.ui.graphics.vector.ImageVector, description: String, onClick: () -> Unit) {
    FilledIconButton(onClick = onClick, modifier = Modifier.size(56.dp)) { Icon(icon, contentDescription = description) }
}

/** Dibuja las operaciones en coordenadas del dispositivo, escaladas al ancho disponible. */
@Composable
internal fun MirrorCanvas(info: ScreenInfo, ops: List<MirrorOp>, version: Long, modifier: Modifier = Modifier) {
    val paint = remember { Paint(Paint.ANTI_ALIAS_FLAG).apply { typeface = Typeface.MONOSPACE } }
    Canvas(modifier) {
        // version obliga a redibujar aunque la lista sea la misma instancia.
        @Suppress("UNUSED_EXPRESSION") version
        val factor = size.width / info.width
        scale(factor, factor, pivot = Offset.Zero) {
            clipRect(0f, 0f, info.width.toFloat(), info.height.toFloat()) {
                ops.forEach { draw(it, info, paint) }
            }
        }
    }
}

private fun color(c: Int) = Color(rgb565ToArgb(c))

private fun style(fill: Boolean): DrawStyle = if (fill) Fill else Stroke(1f)

private fun DrawScope.draw(op: MirrorOp, info: ScreenInfo, paint: Paint) {
    when (op) {
        is MirrorOp.Info -> Unit
        is MirrorOp.FillScreen -> drawRect(color(op.color), Offset.Zero, Size(info.width.toFloat(), info.height.toFloat()))
        is MirrorOp.Rect -> drawRect(color(op.color), Offset(op.x.toFloat(), op.y.toFloat()), Size(op.w.toFloat(), op.h.toFloat()), style = style(op.fill))
        is MirrorOp.RoundRect -> drawRoundRect(
            color(op.color),
            Offset(op.x.toFloat(), op.y.toFloat()),
            Size(op.w.toFloat(), op.h.toFloat()),
            CornerRadius(op.r.toFloat()),
            style = style(op.fill),
        )
        is MirrorOp.Circle -> drawCircle(color(op.color), op.r.toFloat(), Offset(op.x.toFloat(), op.y.toFloat()), style = style(op.fill))
        is MirrorOp.Ellipse -> drawOval(
            color(op.color),
            Offset((op.x - op.rx).toFloat(), (op.y - op.ry).toFloat()),
            Size(2f * op.rx, 2f * op.ry),
            style = style(op.fill),
        )
        is MirrorOp.Triangle -> {
            val path = Path().apply {
                moveTo(op.x1.toFloat(), op.y1.toFloat())
                lineTo(op.x2.toFloat(), op.y2.toFloat())
                lineTo(op.x3.toFloat(), op.y3.toFloat())
                close()
            }
            drawPath(path, color(op.color), style = style(op.fill))
        }
        is MirrorOp.Line -> drawLine(color(op.color), Offset(op.x0.toFloat(), op.y0.toFloat()), Offset(op.x1.toFloat(), op.y1.toFloat()), 1f)
        is MirrorOp.FastLine -> if (op.vertical) {
            drawRect(color(op.color), Offset(op.x.toFloat(), op.y.toFloat()), Size(1f, op.length.toFloat()))
        } else {
            drawRect(color(op.color), Offset(op.x.toFloat(), op.y.toFloat()), Size(op.length.toFloat(), 1f))
        }
        is MirrorOp.WideLine -> drawLine(color(op.color), Offset(op.ax.toFloat(), op.ay.toFloat()), Offset(op.bx.toFloat(), op.by.toFloat()), op.width.coerceAtLeast(1).toFloat())
        is MirrorOp.Arc -> {
            // El dispositivo mide desde las 6 en sentido horario; Compose, desde las 3.
            val thickness = (op.r - op.innerR).coerceAtLeast(1).toFloat()
            val radius = op.r - thickness / 2
            var sweep = (op.end - op.start).toFloat()
            if (sweep <= 0) sweep += 360f
            drawArc(
                color(op.color),
                startAngle = op.start + 90f,
                sweepAngle = sweep,
                useCenter = false,
                topLeft = Offset(op.x - radius, op.y - radius),
                size = Size(2 * radius, 2 * radius),
                style = Stroke(thickness),
            )
        }
        is MirrorOp.Pixel -> drawRect(color(op.color), Offset(op.x.toFloat(), op.y.toFloat()), Size(1f, 1f))
        is MirrorOp.Text -> drawText(op, paint)
        is MirrorOp.Image -> drawRect(Color.Gray, Offset(op.x.toFloat(), op.y.toFloat()), Size(16f, 16f), style = Stroke(1f))
    }
}

/** Texto en monoespaciada: tamaño 1 = celdas de 6×8 píxeles, como la fuente básica de estas pantallas. */
private fun DrawScope.drawText(op: MirrorOp.Text, paint: Paint) {
    val size = op.size.coerceIn(1, 8)
    val cellW = 6f * size
    val cellH = 8f * size
    val width = cellW * op.text.length
    val left = when (op.align) {
        TextAlign.LEFT -> op.x.toFloat()
        TextAlign.CENTER -> op.x - width / 2
        TextAlign.RIGHT -> op.x - width
    }
    if (op.bg != op.fg) drawRect(color(op.bg), Offset(left, op.y.toFloat()), Size(width, cellH))
    paint.color = rgb565ToArgb(op.fg)
    paint.textSize = cellH
    paint.textScaleX = 1f
    // Ajusta el ancho del glifo a la celda del dispositivo para que el texto ocupe lo mismo.
    val natural = paint.measureText("M").coerceAtLeast(1f)
    paint.textScaleX = cellW / natural
    drawContext.canvas.nativeCanvas.drawText(op.text, left, op.y + cellH * 0.8f, paint)
}

/** Modo de interfaz de usuario: reservado, pendiente de definir (SPEC-002). */
@Composable
internal fun UiModePlaceholder() {
    Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(Icons.Outlined.Construction, contentDescription = null, modifier = Modifier.size(48.dp))
            Text(stringResource(R.string.bruce_mode_ui), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.bruce_ui_pending), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.size(1.dp))
        }
    }
}
