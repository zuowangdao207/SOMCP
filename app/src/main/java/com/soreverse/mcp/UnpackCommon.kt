// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Shared pieces for the DEXFORGE bench pages: header, badge, stepper, info dialog,
// job submission and Magisk DenyList helpers. The same helpers back both the manual
// console and the MCP tools, so behaviour stays identical across entry points.
package com.soreverse.mcp

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.soreverse.mcp.dexforge.AndroidDexEnv
import com.soreverse.mcp.dexforge.DexJobManager
import com.soreverse.mcp.dexforge.DexTarget
import com.soreverse.mcp.dexforge.DexText
import com.soreverse.mcp.dexforge.EngineType
import com.soreverse.mcp.dexforge.RootShell
import com.soreverse.mcp.dexforge.ScriptLibrary
import com.soreverse.mcp.dexforge.UnpackPrefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/* ------------------------------------------------------------------ */
/* Composable building blocks                                          */
/* ------------------------------------------------------------------ */

@Composable
internal fun UnpackHeader(kicker: String, title: String, body: String) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        MonoText(kicker, color = MaterialTheme.colorScheme.onSurfaceVariant)
        HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
        Text(
            title,
            style = MaterialTheme.typography.headlineLarge,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onBackground
        )
        Text(
            body,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
internal fun UnpackBadge(text: String, active: Boolean = false) {
    val accent = MaterialTheme.colorScheme.primary
    Box(
        Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(if (active) accent else accent.copy(alpha = 0.12f))
            .padding(horizontal = 8.dp, vertical = 3.dp)
    ) {
        Text(
            text,
            style = MaterialTheme.typography.labelSmall,
            color = if (active) Color.White else accent,
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
internal fun UnpackStepper(
    title: String,
    desc: String,
    value: Int,
    unit: String,
    min: Int,
    max: Int,
    step: Int,
    onChange: (Int) -> Unit
) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurface)
            MonoText(
                desc,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2
            )
        }
        StepButton("−") { onChange((value - step).coerceIn(min, max)) }
        MonoText(
            "$value $unit",
            modifier = Modifier.width(72.dp).padding(horizontal = 6.dp),
            color = MaterialTheme.colorScheme.onSurface
        )
        StepButton("+") { onChange((value + step).coerceIn(min, max)) }
    }
}

@Composable
private fun StepButton(glyph: String, onClick: () -> Unit) {
    Button(
        onClick = onClick,
        shape = RoundedCornerShape(10.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant,
            contentColor = MaterialTheme.colorScheme.onSurface
        ),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 14.dp, vertical = 4.dp)
    ) { Text(glyph, fontWeight = FontWeight.Bold) }
}

@Composable
internal fun UnpackInfoDialog(title: String, body: String, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title, fontWeight = FontWeight.SemiBold) },
        text = {
            Text(
                body,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("知道了") } }
    )
}

/* ------------------------------------------------------------------ */
/* Actions                                                             */
/* ------------------------------------------------------------------ */

/**
 * Submit an unpack job for the target already picked in the console.
 * Returns a human-readable error message, or null on success.
 */
internal fun submitUnpack(
    context: Context,
    prefs: UnpackPrefs,
    zh: Boolean,
    type: EngineType,
    scriptAsset: String? = null
): String? {
    val pkg = prefs.lastPackage
    if (pkg.isBlank()) return if (zh) "先在「脱壳」页选择目标应用" else "Pick a target app first"
    if (!DexText.isPackage(pkg)) return if (zh) "包名不合法" else "Invalid package name"
    if (scriptAsset != null) {
        prefs.fridaScript = scriptAsset
        ScriptLibrary.forced = scriptAsset
    }
    val env = AndroidDexEnv(context)
    return try {
        DexJobManager.submit(env, DexTarget(pkg, prefs.lastLabel), type, prefs.toConfig())
        null
    } catch (e: IllegalStateException) {
        e.message ?: (if (zh) "任务排队失败" else "Submit failed")
    }
}

/** Add/remove the current target in the Magisk DenyList. Returns (ok, message). */
internal suspend fun magiskDenyList(pkg: String, add: Boolean): Pair<Boolean, String> =
    withContext(Dispatchers.IO) {
        if (pkg.isBlank()) return@withContext false to "先选择目标应用"
        val w = RootShell.exec("command -v magisk 2>/dev/null", 10)
        var bin = w.out?.trim().orEmpty()
        if (bin.isEmpty()) {
            val cand = "/data/adb/magisk/magisk64"
            val ex = RootShell.exec("[ -x " + RootShell.quote(cand) + " ] && echo YES", 8)
            if (ex.out?.contains("YES") == true) bin = cand
        }
        if (bin.isEmpty()) {
            return@withContext false to "未找到 Magisk CLI；KernelSU / APatch 请使用各自的隐藏功能"
        }
        val action = if (add) "add" else "rm"
        val cmd = RootShell.quote(bin) + " --denylist " + action + " " +
            RootShell.quote(pkg) + " 2>&1"
        val r = RootShell.exec(cmd, 20)
        val msg = r.out?.trim().orEmpty().ifEmpty { "完成" }
        (r.code == 0) to msg
    }

internal fun openUrl(context: Context, url: String) {
    runCatching {
        val i = Intent(Intent.ACTION_VIEW, Uri.parse(url))
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(i)
    }.onFailure {
        copy(context, url, "已复制链接")
    }
}
