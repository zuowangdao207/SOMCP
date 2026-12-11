// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 引擎：每条独立的内存取证链路，可单独运行，也可交给「智能一键」自动编排。
package com.soreverse.mcp

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.soreverse.mcp.dexforge.EngineType
import com.soreverse.mcp.dexforge.UnpackPrefs

@Composable
internal fun UnpackEnginesTab(t: UiText, onNavigate: (MainTab) -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val prefs = remember { UnpackPrefs(context) }
    val metrics = LocalUiMetrics.current
    val zh = t.zh
    val selected = EngineType.fromCode(prefs.engine)

    fun toast(msg: String) = Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()

    fun run(type: EngineType) {
        val err = submitUnpack(context, prefs, zh, type)
        if (err != null) {
            toast(err)
        } else {
            toast(if (zh) "已提交 ${type.title} 任务" else "Submitted ${type.title}")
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
            kicker = "02 / STRATEGIES",
            title = if (zh) "引擎" else "Engines",
            body = if (zh)
                "每种策略对应一条独立的内存取证链路，可单独运行，也可交给「智能一键」自动编排。"
            else "Each strategy is an independent forensics pipeline; run it standalone or let AUTO orchestrate."
        )

        EngineType.values().forEachIndexed { index, e ->
            ModernCard(title = e.title, subtitle = e.code) {
                Text(e.desc, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    UnpackBadge(if (e.root) "ROOT" else "NO ROOT")
                    UnpackBadge(if (e.needsLaunch) (if (zh) "启动进程" else "Launch") else (if (zh) "静态" else "Static"))
                    Spacer(Modifier.weight(1f))
                    if (e == selected) UnpackBadge(if (zh) "当前选择" else "Selected", active = true)
                }
                Spacer(Modifier.height(12.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Spacer(Modifier.weight(1f))
                    Button(onClick = { run(e) }) { Text(if (zh) "运行" else "Run") }
                }
            }
        }

        ModernCard(title = if (zh) "当前参数" else "Current options") {
            MonoText(
                (if (zh) "等待" else "Wait") + " ${prefs.waitSeconds}s  ·  " +
                    (if (zh) "上限" else "Ceiling") + " ${prefs.maxScanMb}MB  ·  " +
                    (if (zh) "自动导出" else "Auto-export") + " " + (if (prefs.autoExport) (if (zh) "开" else "on") else (if (zh) "关" else "off")),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(6.dp))
            MonoText(prefs.outDir.ifBlank { if (zh) "仅应用沙箱" else "Sandbox only" }, maxLines = 1)
        }

        ModernCard(title = if (zh) "说明" else "Notes") {
            Text(
                if (zh)
                    "冻结进程期间目标应用会短暂无响应，扫描结束后自动恢复。若壳带反调试，请在「脚本」页先导出反检测脚本配合使用。"
                else "The target briefly freezes during scanning and resumes afterwards. For anti-debug shells, use the anti-detection script on the Scripts page first.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
