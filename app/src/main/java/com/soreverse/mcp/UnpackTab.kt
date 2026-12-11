// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Manual unpack console. The same DexJobManager the MCP tools drive is driven here by hand:
// pick a target, choose an engine, watch progress and logs, read the result. MCP and the UI
// share one job registry, so a job started in either place shows up in the other.
package com.soreverse.mcp

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.soreverse.mcp.dexforge.AndroidDexEnv
import com.soreverse.mcp.dexforge.DexCarver
import com.soreverse.mcp.dexforge.DexJobManager
import com.soreverse.mcp.dexforge.DexRunner
import com.soreverse.mcp.dexforge.DexText
import com.soreverse.mcp.dexforge.DexTarget
import com.soreverse.mcp.dexforge.EngineType
import com.soreverse.mcp.dexforge.FreezeGuard
import com.soreverse.mcp.dexforge.PackerDetector
import com.soreverse.mcp.dexforge.RootShell
import com.soreverse.mcp.dexforge.UnpackApp
import com.soreverse.mcp.dexforge.UnpackAppRepo
import com.soreverse.mcp.dexforge.UnpackPrefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private data class JobSnapshot(
    val id: String,
    val pkg: String,
    val label: String,
    val engine: String,
    val state: String,
    val elapsedMs: Long,
    val stage: String,
    val stageCurrent: Long,
    val stageTotal: Long,
    val error: String,
    val lines: List<String>,
    val result: DexRunner.Result?
)

private fun snapshotOf(job: DexJobManager.Job, lines: List<String>): JobSnapshot = JobSnapshot(
    id = job.id,
    pkg = job.pkg,
    label = job.label,
    engine = job.engineCode,
    state = job.state,
    elapsedMs = job.elapsedMs(),
    stage = job.stage,
    stageCurrent = job.stageCurrent,
    stageTotal = job.stageTotal,
    error = job.error,
    lines = lines.takeLast(2000),
    result = job.result
)

private fun prettyElapsed(ms: Long): String {
    val s = ms / 1000
    return if (s >= 60) "${s / 60}m ${(s % 60).toString().padStart(2, '0')}s" else "${s}s"
}

private fun prettyBytes(n: Long): String = when {
    n >= 1024L * 1024 * 1024 -> String.format(java.util.Locale.US, "%.2f GB", n / 1073741824.0)
    n >= 1024 * 1024 -> String.format(java.util.Locale.US, "%.1f MB", n / 1048576.0)
    else -> "${n / 1024} KB"
}

@Composable
internal fun UnpackTab(t: UiText, onBack: () -> Unit) {
    val context = LocalContext.current
    val prefs = remember { UnpackPrefs(context) }
    val env = remember { AndroidDexEnv(context) }
    val metrics = LocalUiMetrics.current

    var apps by remember { mutableStateOf<List<UnpackApp>>(emptyList()) }
    var showPicker by remember { mutableStateOf(false) }
    var pickerFilter by remember { mutableStateOf("") }
    var includeSystem by remember { mutableStateOf(prefs.includeSystemApps) }

    var pkg by remember { mutableStateOf(prefs.lastPackage) }
    var label by remember { mutableStateOf(prefs.lastLabel) }
    var engine by remember { mutableStateOf(prefs.engine) }
    var strongMode by remember { mutableStateOf(prefs.strongMode) }
    var waitSeconds by remember { mutableStateOf(prefs.waitSeconds) }
    var captureRounds by remember { mutableStateOf(prefs.captureRounds) }
    var maxScanMb by remember { mutableStateOf(prefs.maxScanMb) }
    var keepTemp by remember { mutableStateOf(prefs.keepTemp) }
    var outDir by remember { mutableStateOf(prefs.outDir) }

    var rootOk by remember { mutableStateOf(false) }
    var packer by remember { mutableStateOf<PackerDetector.Result?>(null) }
    var detecting by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }

    var jobId by remember { mutableStateOf(DexJobManager.active()?.id) }
    // Set when the user picks a job from the history list: auto-follow must not steal the view.
    var pinned by remember { mutableStateOf(false) }
    var snapshot by remember { mutableStateOf<JobSnapshot?>(null) }
    var history by remember { mutableStateOf<List<JobSnapshot>>(emptyList()) }

    val running = snapshot?.state == "running" || snapshot?.state == "queued"

    LaunchedEffect(Unit) {
        rootOk = withContext(Dispatchers.IO) { runCatching { RootShell.isRoot() }.getOrDefault(false) }
        // Rescue a target left frozen by a previous run that was killed mid-freeze.
        if (rootOk) {
            withContext(Dispatchers.IO) {
                runCatching { FreezeGuard.resumeAll(env) }.getOrDefault(0)
            }.let { if (it > 0) message = if (t.zh) "已恢复 $it 个被冻结的目标进程" else "Resumed $it frozen target process(es)" }
        }
        history = DexJobManager.list().take(12).map { snapshotOf(it, emptyList()) }
    }

    // Follow the selected job: poll state + pull only the log lines that are new.
    LaunchedEffect(jobId) {
        val id = jobId ?: return@LaunchedEffect
        var cursor = 0L
        var acc = emptyList<String>()
        while (true) {
            val job = DexJobManager.get(id) ?: break
            acc = (acc + job.linesFrom(cursor)).takeLast(2000)
            cursor = job.logSeq()
            snapshot = snapshotOf(job, acc)
            if (!job.active()) {
                history = DexJobManager.list().take(12).map { snapshotOf(it, emptyList()) }
                break
            }
            delay(500)
        }
    }

    // A job started from an MCP client while this tab is open must show up here too —
    // unless the user pinned a finished job from the history list.
    LaunchedEffect(Unit) {
        while (true) {
            if (!pinned) {
                val live = DexJobManager.active()
                if (live != null && live.id != jobId) jobId = live.id
            }
            delay(1_000)
        }
    }

    if (showPicker) {
        LaunchedEffect(includeSystem) {
            apps = withContext(Dispatchers.IO) { UnpackAppRepo.load(context, includeSystem) }
        }
    }

    fun persist() {
        prefs.lastPackage = pkg
        prefs.lastLabel = label
        prefs.engine = engine
        prefs.strongMode = strongMode
        prefs.waitSeconds = waitSeconds
        prefs.captureRounds = captureRounds
        prefs.maxScanMb = maxScanMb
        prefs.keepTemp = keepTemp
        prefs.outDir = outDir
        prefs.includeSystemApps = includeSystem
    }

    fun start() {
        if (pkg.isBlank()) {
            message = if (t.zh) "先选一个目标应用" else "Pick a target app first"
            return
        }
        if (!DexText.isPackage(pkg)) {
            message = if (t.zh) "包名不合法" else "Invalid package name"
            return
        }
        persist()
        val type = EngineType.fromCode(engine) ?: EngineType.AUTO
        try {
            val job = DexJobManager.submit(env, DexTarget(pkg, label), type, prefs.toConfig())
            jobId = job.id
            pinned = false
            snapshot = null
            message = null
        } catch (e: IllegalStateException) {
            message = e.message
        }
    }

    Column(Modifier.fillMaxSize()) {
        ScreenHeader(
            title = if (t.zh) "脱壳工作台" else "Unpack bench",
            subtitle = if (t.zh) "手动脱壳 · 与 MCP 共用同一任务队列" else "Manual unpack · shares the job queue with MCP",
            showBack = true,
            onBack = onBack,
            trailing = {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    StatusChip(
                        if (rootOk) (if (t.zh) "Root 已授权" else "Root granted") else (if (t.zh) "未获得 Root" else "No root"),
                        if (rootOk) statusSuccess() else statusWarning()
                    )
                }
            }
        )

        Column(
            Modifier
                .fillMaxSize()
                .padding(horizontal = metrics.pagePad)
                .verticalScroll(rememberScrollState())
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(metrics.sectionGap)
        ) {
            /* ── 目标 ───────────────────────────────────────────── */
            SectionTitle(if (t.zh) "目标" else "Target")
            ModernCard(
                title = if (label.isBlank()) (if (t.zh) "未选择应用" else "No app selected") else label,
                subtitle = pkg.ifBlank { if (t.zh) "点右侧按钮选择" else "Use the button to pick one" },
                footer = packer?.let {
                    if (t.zh) "加固识别：${it.summary()}" else "Packer: ${it.summary()}"
                } ?: if (t.zh) "可先「识别加固」，不启动目标进程" else "Run fingerprint first — it does not start the target"
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { showPicker = true },
                        shape = RoundedCornerShape(metrics.controlRadius),
                        modifier = Modifier.weight(1f)
                    ) { Text(if (t.zh) "选择应用" else "Pick app") }

                    Button(
                        onClick = {
                            if (pkg.isBlank()) {
                                message = if (t.zh) "先选一个目标应用" else "Pick a target app first"
                                return@Button
                            }
                            if (!DexText.isPackage(pkg)) {
                                message = if (t.zh) "包名不合法" else "Invalid package name"
                                return@Button
                            }
                            detecting = true
                        },
                        enabled = !detecting && !running,
                        shape = RoundedCornerShape(metrics.controlRadius),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceVariant,
                            contentColor = MaterialTheme.colorScheme.onSurface
                        ),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.Search, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (detecting) (if (t.zh) "识别中…" else "Scanning…") else (if (t.zh) "识别加固" else "Fingerprint"))
                    }
                }
                packer?.let { p ->
                    Spacer(Modifier.height(10.dp))
                    if (p.hits.isNotEmpty()) {
                        MonoText(
                            (if (t.zh) "命中特征 " else "Hits ") + p.hits.joinToString(", "),
                            maxLines = 3,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (p.evidence.isNotEmpty()) {
                        Spacer(Modifier.height(4.dp))
                        MonoText(
                            (if (t.zh) "依据 " else "Evidence ") + p.evidence.joinToString(" · "),
                            maxLines = 4,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            LaunchedEffect(detecting) {
                if (!detecting) return@LaunchedEffect
                val r = withContext(Dispatchers.IO) {
                    runCatching { PackerDetector.detect(env, pkg, UnpackAppRepo.apkPath(context, pkg)) }.getOrNull()
                }
                packer = r
                detecting = false
            }

            /* ── 引擎 ───────────────────────────────────────────── */
            SectionTitle(if (t.zh) "引擎" else "Engine")
            ModernCard(
                title = EngineType.fromCode(engine)?.title ?: engine,
                subtitle = EngineType.fromCode(engine)?.code ?: "",
                footer = EngineType.fromCode(engine)?.desc ?: ""
            ) {
                ChipRow(
                    EngineType.values().map { it.name.lowercase() to it.title },
                    engine,
                    { engine = it }
                )
            }

            /* ── 参数 ───────────────────────────────────────────── */
            SectionTitle(if (t.zh) "参数" else "Options")
            ModernCard(title = if (t.zh) "捕获策略" else "Capture strategy") {
                ToggleRow(
                    if (t.zh) "强力捕获（多轮冻结，抗反调试）" else "Strong capture (multi-round freeze)",
                    strongMode
                ) { strongMode = it }
                GroupDivider()
                SliderRow(
                    if (t.zh) "等待解密" else "Wait for decryption",
                    "$waitSeconds s",
                    waitSeconds.toFloat(),
                    3f..60f
                ) { waitSeconds = it.toInt() }
                SliderRow(
                    if (t.zh) "捕获轮次" else "Capture rounds",
                    "$captureRounds",
                    captureRounds.toFloat(),
                    1f..6f
                ) { captureRounds = it.toInt() }
                SliderRow(
                    if (t.zh) "扫描上限" else "Scan ceiling",
                    "$maxScanMb MB",
                    maxScanMb.toFloat(),
                    64f..2048f
                ) { maxScanMb = it.toInt() }
                GroupDivider()
                ToggleRow(if (t.zh) "保留原始内存段" else "Keep raw memory segments", keepTemp) { keepTemp = it }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = outDir,
                    onValueChange = { outDir = it },
                    singleLine = true,
                    label = { Text(if (t.zh) "导出目录（留空=仅应用沙箱）" else "Export dir (empty = app sandbox only)") },
                    modifier = Modifier.fillMaxWidth()
                )
            }

            /* ── 控制 ───────────────────────────────────────────── */
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = { start() },
                    enabled = !running,
                    shape = RoundedCornerShape(metrics.controlRadius),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = Color.White
                    ),
                    modifier = Modifier.weight(1f).height(50.dp)
                ) {
                    Icon(Icons.Default.PlayArrow, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (t.zh) "开始脱壳" else "Start", fontWeight = FontWeight.SemiBold)
                }
                Button(
                    onClick = { jobId?.let { DexJobManager.cancel(it) } },
                    enabled = running,
                    shape = RoundedCornerShape(metrics.controlRadius),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer
                    ),
                    modifier = Modifier.weight(1f).height(50.dp)
                ) {
                    Icon(Icons.Default.Stop, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (t.zh) "取消" else "Cancel")
                }
            }

            message?.let {
                Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }

            /* ── 进度 ───────────────────────────────────────────── */
            snapshot?.let { snap ->
                SectionTitle(if (t.zh) "任务" else "Job")
                ModernCard(
                    title = "${snap.id} · ${snap.pkg}",
                    subtitle = "${snap.engine} · ${prettyElapsed(snap.elapsedMs)}",
                    footer = snap.error
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        StatusChip(
                            snap.state,
                            when (snap.state) {
                                "done" -> statusSuccess()
                                "failed", "cancelled" -> MaterialTheme.colorScheme.error
                                else -> MaterialTheme.colorScheme.primary
                            }
                        )
                        MonoText(
                            if (snap.stage.isEmpty()) "—" else "${snap.stage} ${snap.stageCurrent}/${snap.stageTotal}",
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    ProgressBar(
                        fraction = if (snap.stageTotal > 0) {
                            (snap.stageCurrent.toFloat() / snap.stageTotal).coerceIn(0f, 1f)
                        } else if (snap.state == "done") 1f else 0f
                    )
                }

                JobLogPanel(snap.lines, Modifier.fillMaxWidth().height(260.dp))

                snap.result?.let { r ->
                    ModernCard(
                        title = if (t.zh) "产出" else "Output",
                        subtitle = "${r.dexes.size} DEX · ${r.prettyTotal()} · ${r.prettyDuration()}",
                        footer = r.outDir
                    ) {
                        if (r.dexes.isEmpty()) {
                            Text(
                                if (t.zh) "没有取到 DEX，换深度扫描或核对加固厂商" else "No DEX — try deep scan or check the packer",
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        r.dexes.take(40).forEach { d -> DexRow(d) }
                        if (r.libs.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            MonoText(
                                (if (t.zh) "壳 SO " else "Packer SOs ") + r.libs.size,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = { copy(context, r.outDir, t.copied) },
                                shape = RoundedCornerShape(metrics.controlRadius),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Default.ContentCopy, null, Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(if (t.zh) "复制路径" else "Copy path")
                            }
                            Button(
                                onClick = {
                                    val report = java.io.File(r.outDir, "report.txt")
                                    if (report.isFile) copy(context, report.readText(), t.copied)
                                },
                                shape = RoundedCornerShape(metrics.controlRadius),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                    contentColor = MaterialTheme.colorScheme.onSurface
                                ),
                                modifier = Modifier.weight(1f)
                            ) { Text(if (t.zh) "复制报告" else "Copy report") }
                        }
                    }
                }
            }

            /* ── 历史 ───────────────────────────────────────────── */
            if (history.isNotEmpty()) {
                SectionTitle(if (t.zh) "历史任务" else "Recent jobs")
                ModernCard(title = if (t.zh) "点击切换查看" else "Tap to inspect") {
                    history.forEach { h ->
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clickable {
                                    jobId = h.id
                                    pinned = true
                                }
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            StatusDot(ok = h.state == "done")
                            Column(Modifier.weight(1f)) {
                                MonoText("${h.id} · ${h.pkg}", maxLines = 1)
                                Text(
                                    "${h.engine} · ${h.state} · ${h.result?.dexes?.size ?: 0} DEX",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        GroupDivider()
                    }
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = {
                            val removed = DexJobManager.pruneOutputs(env.filesDir(), 2)
                            message = if (t.zh) "已清理 $removed 个旧输出目录" else "Removed $removed old output dirs"
                        },
                        shape = RoundedCornerShape(metrics.controlRadius),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceVariant,
                            contentColor = MaterialTheme.colorScheme.onSurface
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Delete, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (t.zh) "清理旧产出（每包保留 2 份）" else "Prune old outputs (keep 2 per app)")
                    }
                }
            }
        }
    }

    /* ── 应用选择弹窗 ─────────────────────────────────────────────── */
    if (showPicker) {
        val visible = apps.filter {
            pickerFilter.isBlank() ||
                it.label.contains(pickerFilter, true) ||
                it.pkg.contains(pickerFilter, true)
        }
        AlertDialog(
            onDismissRequest = { showPicker = false },
            title = { Text(if (t.zh) "选择目标应用" else "Pick a target app") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = pickerFilter,
                        onValueChange = { pickerFilter = it },
                        singleLine = true,
                        label = { Text(if (t.zh) "搜索名称或包名" else "Search label or package") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    ToggleRow(if (t.zh) "包含系统应用" else "Include system apps", includeSystem) {
                        includeSystem = it
                    }
                    LazyColumn(Modifier.heightIn(max = 380.dp)) {
                        items(visible, key = { it.pkg }) { app ->
                            Column(
                                Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        pkg = app.pkg
                                        label = app.label
                                        packer = null
                                        showPicker = false
                                    }
                                    .padding(vertical = 8.dp)
                            ) {
                                Text(app.label, fontWeight = FontWeight.Medium)
                                MonoText(
                                    "${app.pkg} · ${app.versionName}",
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showPicker = false }) { Text(if (t.zh) "关闭" else "Close") }
            }
        )
    }
}

@Composable
private fun SliderRow(
    title: String,
    value: String,
    current: Float,
    range: ClosedFloatingPointRange<Float>,
    onChange: (Float) -> Unit
) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(title, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
            MonoText(value, color = MaterialTheme.colorScheme.primary)
        }
        Slider(value = current, onValueChange = onChange, valueRange = range)
    }
}

@Composable
private fun ProgressBar(fraction: Float) {
    Box(
        Modifier
            .fillMaxWidth()
            .height(6.dp)
            .clip(CircleShape)
            .background(MaterialTheme.colorScheme.outline.copy(alpha = 0.3f))
    ) {
        Box(
            Modifier
                .fillMaxWidth(fraction.coerceIn(0f, 1f))
                .height(6.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary)
        )
    }
}

@Composable
private fun DexRow(d: DexCarver.Dex) {
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            MonoText(
                d.file?.name ?: "?",
                modifier = Modifier.weight(1f),
                color = MaterialTheme.colorScheme.onSurface
            )
            MonoText(d.prettySize(), color = MaterialTheme.colorScheme.primary)
        }
        MonoText(
            "${d.classes} ${if (d.classes == 1) "class" else "classes"} · v${d.version} · ${d.sha256.take(12)}",
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        MonoText(d.source, color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f), maxLines = 1)
    }
}

@Composable
private fun JobLogPanel(lines: List<String>, modifier: Modifier = Modifier) {
    val listState = rememberLazyListState()
    LaunchedEffect(lines.size) {
        if (lines.isNotEmpty()) listState.scrollToItem(lines.lastIndex)
    }
    if (lines.isEmpty()) {
        Box(modifier, contentAlignment = Alignment.Center) {
            Text("—", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        return
    }
    LazyColumn(
        state = listState,
        modifier = modifier
            .clip(RoundedCornerShape(24.dp))
            .background(Glass.bgDeep)
            .border(1.dp, Glass.stroke, RoundedCornerShape(24.dp)),
        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp)
    ) {
        itemsIndexed(lines, key = { index, line -> "$index:$line" }) { _, raw ->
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
                Text(
                    level.ifEmpty { "··" },
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(color.copy(alpha = 0.14f))
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                    color = color,
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    msg,
                    Modifier.weight(1f),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurface,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}
