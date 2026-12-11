// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 日志：汇总所有脱壳任务的命令与输出证据链。每条命令都在 su 下执行。
package com.soreverse.mcp

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import com.soreverse.mcp.dexforge.DexJobManager
import kotlinx.coroutines.delay

@Composable
internal fun UnpackLogsTab(t: UiText) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val metrics = LocalUiMetrics.current
    val zh = t.zh

    var lines by remember { mutableStateOf<List<String>>(emptyList()) }
    var running by remember { mutableStateOf(false) }
    val listState = rememberLazyListState()

    LaunchedEffect(Unit) {
        while (true) {
            running = DexJobManager.active() != null
            val all = ArrayList<String>()
            DexJobManager.list().forEach { job ->
                all.add("== ${job.id}  ${job.pkg}  [${job.state}] ==")
                all.addAll(job.tail(500))
            }
            lines = all
            delay(1_000)
        }
    }

    LaunchedEffect(lines.size) {
        if (lines.isNotEmpty()) listState.scrollToItem(lines.lastIndex)
    }

    Column(
        Modifier
            .fillMaxSize()
            .padding(horizontal = metrics.pagePad)
            .padding(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(metrics.sectionGap)
    ) {
        UnpackHeader(
            kicker = "05 / CONSOLE",
            title = if (zh) "日志" else "Logs",
            body = if (zh) "每条命令都在 su 下执行；这里的输出就是脱壳过程的完整证据链。" else "Every command runs under su; this is the full evidence chain."
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            StatusChip(
                if (running) (if (zh) "RUNNING" else "RUNNING") else "IDLE",
                if (running) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.weight(1f))
            OutlinedButton(onClick = { copy(context, lines.joinToString("\n"), t.copied) }) {
                Text(if (zh) "复制全部" else "Copy all")
            }
        }

        LazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 240.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(Glass.bgDeep)
                .border(1.dp, Glass.stroke, RoundedCornerShape(24.dp)),
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp)
        ) {
            itemsIndexed(lines, key = { i, l -> "$i:$l" }) { _, raw ->
                if (raw.startsWith("== ")) {
                    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
                        Text(
                            raw,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    return@itemsIndexed
                }
                val parts = raw.split("  ", limit = 3)
                val time = parts.getOrNull(0).orEmpty()
                val level = parts.getOrNull(1).orEmpty()
                val msg = if (parts.size >= 3) parts[2] else raw
                val color = when (level) {
                    "ERR" -> MaterialTheme.colorScheme.error
                    "WARN" -> statusWarning()
                    "OK" -> statusSuccess()
                    "INFO" -> MaterialTheme.colorScheme.primary
                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                }
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        time,
                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace
                    )
                    if (level.isNotEmpty()) {
                        Text(
                            level,
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .background(color.copy(alpha = 0.14f))
                                .padding(horizontal = 6.dp, vertical = 2.dp),
                            color = color,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    Text(
                        msg,
                        Modifier.weight(1f),
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }
    }
}
