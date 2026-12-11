// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 壳库：逐家拆解官方企业加固的保护层、DEX 还原位置、推荐链路与难度。
// 数据来自内核 PackerDB，与 MCP 的 unpack_packer_db 工具同一份特征库。
package com.soreverse.mcp

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.font.FontWeight
import com.soreverse.mcp.dexforge.EngineType
import com.soreverse.mcp.dexforge.PackerDB
import com.soreverse.mcp.dexforge.ScriptLibrary
import com.soreverse.mcp.dexforge.UnpackPrefs

@Composable
internal fun UnpackVendorsTab(t: UiText, onNavigate: (MainTab) -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val prefs = remember { UnpackPrefs(context) }
    val metrics = LocalUiMetrics.current
    val zh = t.zh

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = metrics.pagePad)
            .padding(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(metrics.sectionGap)
    ) {
        UnpackHeader(
            kicker = "03 / VENDOR PLAYBOOK",
            title = if (zh) "壳库" else "Packer playbook",
            body = if (zh)
                "官方企业加固逐家拆解：保护层、DEX 还原位置、推荐链路与难度。所有商业壳最终都必须把明文 DEX 交给 ART，这就是可脱的根。"
            else "Per-vendor breakdown: protection layers, DEX restore point, pipeline and difficulty."
        )

        Row(horizontalArrangement = Arrangement.spacedBy(18.dp), modifier = Modifier.fillMaxWidth()) {
            StatItem("${PackerDB.SIGS.size}", if (zh) "厂商" else "Vendors", Modifier.weight(1f))
            StatItem("06", if (zh) "保护层" else "Layers", Modifier.weight(1f))
            StatItem("${EngineType.values().size}", if (zh) "引擎" else "Engines", Modifier.weight(1f))
            StatItem("${ScriptLibrary.ITEMS.size}", if (zh) "脚本" else "Scripts", Modifier.weight(1f))
        }

        MonoText(
            if (zh) "逐家拆解 · 点击卡片底部按钮套用该厂商链路" else "Tap a card's button to apply its pipeline",
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        PackerDB.SIGS.forEachIndexed { index, sig ->
            ModernCard(
                title = sig.name,
                subtitle = "${sig.vendor}  ·  ${if (zh) "难度" else "Difficulty"} ${sig.difficulty}  ·  ${sig.files.size} ${if (zh) "组特征" else "signatures"}",
                footer = sig.note
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    UnpackBadge(sig.category)
                }

                Spacer(Modifier.height(10.dp))
                SectionLabel(if (zh) "保护层" else "Protection")
                Spacer(Modifier.height(4.dp))
                MonoText(
                    sig.layers.joinToString("  ·  "),
                    maxLines = 3,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Spacer(Modifier.height(12.dp))
                SectionLabel(if (zh) "DEX 还原位置" else "DEX restore")
                Spacer(Modifier.height(4.dp))
                Text(sig.recovery, style = MaterialTheme.typography.bodyMedium)

                Spacer(Modifier.height(12.dp))
                SectionLabel(if (zh) "推荐链路" else "Pipeline")
                Spacer(Modifier.height(4.dp))
                MonoText(
                    "内存映射 → 深度扫描 → 私有目录 → VDEX\n脚本  ${sig.script}",
                    maxLines = 2,
                    color = MaterialTheme.colorScheme.onSurface
                )

                Spacer(Modifier.height(14.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    UnpackBadge(if (sig.preferDeep) (if (zh) "DEEP 优先" else "DEEP first") else (if (zh) "MAP 优先" else "MAP first"))
                    Spacer(Modifier.width(6.dp))
                    UnpackBadge("+ ${sig.extraWait}s ${if (zh) "等待" else "wait"}")
                    Spacer(Modifier.weight(1f))
                    androidx.compose.material3.Button(
                        onClick = {
                            prefs.engine = EngineType.AUTO.name.lowercase()
                            prefs.fridaScript = sig.script
                            onNavigate(MainTab.Unpack)
                        },
                        shape = RoundedCornerShape(metrics.controlRadius)
                    ) { Text(if (zh) "用此厂商链路" else "Use pipeline") }
                }
            }
        }
    }
}

@Composable
private fun StatItem(value: String, label: String, modifier: Modifier = Modifier) {
    Column(modifier) {
        MonoText(value, style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onSurface)
        Spacer(Modifier.height(4.dp))
        MonoText(label, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.labelMedium,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}
