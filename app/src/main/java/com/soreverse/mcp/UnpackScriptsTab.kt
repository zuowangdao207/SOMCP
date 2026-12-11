// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 脚本：内置 Frida 运行时脚本库。可查看代码、导出到存储、直接注入运行；
// 不装 frida-server 时，原生内存引擎链路仍可脱壳。
package com.soreverse.mcp

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import com.soreverse.mcp.dexforge.AndroidDexEnv
import com.soreverse.mcp.dexforge.EngineType
import com.soreverse.mcp.dexforge.FridaEngine
import com.soreverse.mcp.dexforge.RootShell
import com.soreverse.mcp.dexforge.ScriptLibrary
import com.soreverse.mcp.dexforge.UnpackPrefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@Composable
internal fun UnpackScriptsTab(t: UiText, onNavigate: (MainTab) -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val prefs = remember { UnpackPrefs(context) }
    val env = remember { AndroidDexEnv(context) }
    val metrics = LocalUiMetrics.current
    val scope = rememberCoroutineScope()
    val zh = t.zh

    var envState by remember { mutableStateOf<FridaEngine.Env?>(null) }
    var detecting by remember { mutableStateOf(false) }
    var helpOpen by remember { mutableStateOf(false) }
    var viewing by remember { mutableStateOf<ScriptLibrary.Item?>(null) }

    fun toast(msg: String) = Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()

    fun refreshEnv() {
        detecting = true
        scope.launch {
            envState = withContext(Dispatchers.IO) { runCatching { FridaEngine.detect() }.getOrNull() }
            detecting = false
        }
    }

    LaunchedEffect(Unit) {
        envState = withContext(Dispatchers.IO) { runCatching { FridaEngine.detect() }.getOrNull() }
    }

    fun exportScript(item: ScriptLibrary.Item) {
        scope.launch {
            toast(if (zh) "正在导出 ${item.asset} …" else "Exporting ${item.asset}…")
            val ok = withContext(Dispatchers.IO) { copyScriptToStorage(env, prefs, item.asset) }
            toast(
                if (ok)
                    if (zh) "已导出到 ${exportDir(prefs)}/scripts/${item.asset}"
                    else "Exported to ${exportDir(prefs)}/scripts/${item.asset}"
                else if (zh) "导出失败，请检查 ROOT / 存储" else "Export failed — check root / storage"
            )
        }
    }

    fun exportAll() {
        scope.launch {
            val count = withContext(Dispatchers.IO) {
                ScriptLibrary.ITEMS.count { copyScriptToStorage(env, prefs, it.asset) }
            }
            toast(if (zh) "已导出 $count 个脚本 → ${exportDir(prefs)}/scripts" else "Exported $count scripts")
        }
    }

    fun inject(item: ScriptLibrary.Item) {
        val err = submitUnpack(context, prefs, zh, EngineType.FRIDA, item.asset)
        if (err != null) {
            toast(err)
        } else {
            toast(if (zh) "已提交 Frida 脱壳任务" else "Frida unpack job submitted")
            onNavigate(MainTab.Unpack)
        }
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = metrics.pagePad)
            .padding(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(metrics.sectionGap)
    ) {
        UnpackHeader(
            kicker = "04 / FRIDA SCRIPTS",
            title = if (zh) "脚本" else "Scripts",
            body = if (zh)
                "内置于 APK 的运行时脚本：Hook 类加载器、抓取内存镜像、转储加固 SO。"
            else "Bundled runtime scripts: hook class loaders, capture memory images, dump packed SOs."
        )

        ModernCard(title = if (zh) "FRIDA 环境" else "Frida environment") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    envState?.summary() ?: (if (detecting) (if (zh) "检测中…" else "Detecting…") else "—"),
                    modifier = Modifier.weight(1f),
                    color = if (envState?.usable() == true) MaterialTheme.colorScheme.onSurface
                    else MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(Modifier.height(10.dp))
            Text(
                if (zh)
                    "脚本模式需要设备上存在 frida-server。没有也能用：所有脱壳引擎都走原生内存链路，不依赖 Frida。"
                else "Script mode needs frida-server. Without it, the native memory engines still work.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { refreshEnv() }) { Text(if (zh) "重新检测" else "Recheck") }
                OutlinedButton(onClick = { helpOpen = true }) { Text(if (zh) "部署说明" else "Setup") }
            }
        }

        ScriptLibrary.ITEMS.forEachIndexed { _, item ->
            ModernCard(title = item.title, subtitle = item.tag) {
                Text(item.desc, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(13.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { viewing = item }) { Text(if (zh) "查看代码" else "Code") }
                    OutlinedButton(onClick = { exportScript(item) }) { Text(if (zh) "导出" else "Export") }
                    Spacer(Modifier.weight(1f))
                    Button(onClick = { inject(item) }) { Text(if (zh) "注入运行" else "Inject") }
                }
            }
        }

        OutlinedButton(onClick = { exportAll() }, modifier = Modifier.fillMaxWidth()) {
            Text(if (zh) "导出全部脚本" else "Export all scripts")
        }
        MonoText(
            if (zh) "脚本经 send() 回传 DEX 字节，配套 host 工具负责修复与落盘。\n仅用于自有应用 / 授权测试。"
            else "Scripts stream DEX bytes back; host tooling repairs and writes them.\nFor owned apps / authorised testing only.",
            maxLines = 4,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }

    if (helpOpen) {
        UnpackInfoDialog(
            title = "FRIDA",
            body = if (zh)
                "部署 frida-server\n" +
                    "1. 下载与设备架构一致的 frida-server\n" +
                    "2. su 后推送到 /data/local/tmp/frida-server\n" +
                    "3. chmod 755 /data/local/tmp/frida-server\n" +
                    "4. 后台启动：su -c \"/data/local/tmp/frida-server -D &\"\n\n" +
                    "脚本模式的注入会自动检测并启动 server；没有 Frida 时，其余引擎仍可正常脱壳。"
            else
                "Deploy frida-server\n" +
                    "1. Download the frida-server matching your ABI\n" +
                    "2. Push to /data/local/tmp/frida-server via su\n" +
                    "3. chmod 755 /data/local/tmp/frida-server\n" +
                    "4. Start in background: su -c \"/data/local/tmp/frida-server -D &\"\n\n" +
                    "Injection auto-detects and starts the server; other engines work without Frida.",
            onDismiss = { helpOpen = false }
        )
    }

    viewing?.let { item ->
        val code = remember(item.asset) { FridaEngine.readAsset(env, item.asset) }
        AlertDialog(
            onDismissRequest = { viewing = null },
            title = { Text(item.title, fontWeight = FontWeight.SemiBold) },
            text = {
                Column {
                    MonoText(item.tag, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(8.dp))
                    Column(
                        Modifier
                            .heightIn(max = 320.dp)
                            .verticalScroll(rememberScrollState())
                            .padding(8.dp)
                    ) {
                        Text(
                            code,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            },
            confirmButton = {
                Row {
                    TextButton(onClick = { copy(context, code, t.copied) }) { Text(if (zh) "复制" else "Copy") }
                    Spacer(Modifier.width(8.dp))
                    Button(onClick = { viewing = null; inject(item) }) { Text(if (zh) "注入运行" else "Inject") }
                }
            }
        )
    }
}

private fun exportDir(prefs: UnpackPrefs): String =
    prefs.outDir.ifBlank { "/sdcard/DEXFORGE" }

private suspend fun copyScriptToStorage(
    env: AndroidDexEnv,
    prefs: UnpackPrefs,
    asset: String
): Boolean = withContext(Dispatchers.IO) {
    val js = FridaEngine.readAsset(env, asset)
    if (js.isBlank()) return@withContext false
    val local: File? = FridaEngine.writeScript(env, asset, js)
    if (local == null) return@withContext false
    val dir = exportDir(prefs) + "/scripts"
    val dest = "$dir/$asset"
    val r = RootShell.exec(
        "mkdir -p " + RootShell.quote(dir) + " && cp " +
            RootShell.quote(local.absolutePath) + " " + RootShell.quote(dest) +
            " && chmod 644 " + RootShell.quote(dest) + " && echo OK",
        30
    )
    r.out?.contains("OK") == true
}
