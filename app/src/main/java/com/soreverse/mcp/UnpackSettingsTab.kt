// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 设置：输出目录、采集参数、对抗检测（Magisk DenyList）、关于与开源信息。
// 所有参数只影响脱壳流程，不修改目标应用；手动控制台与 MCP 共用同一份默认值。
package com.soreverse.mcp

import android.widget.Toast
import androidx.compose.foundation.clickable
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.soreverse.mcp.dexforge.EngineType
import com.soreverse.mcp.dexforge.PackerDB
import com.soreverse.mcp.dexforge.ScriptLibrary
import com.soreverse.mcp.dexforge.UnpackPrefs
import kotlinx.coroutines.launch

@Composable
internal fun UnpackSettingsTab(t: UiText) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val prefs = remember { UnpackPrefs(context) }
    val metrics = LocalUiMetrics.current
    val scope = rememberCoroutineScope()
    val zh = t.zh

    var outDir by remember { mutableStateOf(prefs.outDir) }
    var autoExport by remember { mutableStateOf(prefs.autoExport) }
    var keepTemp by remember { mutableStateOf(prefs.keepTemp) }
    var waitSeconds by remember { mutableStateOf(prefs.waitSeconds) }
    var maxScanMb by remember { mutableStateOf(prefs.maxScanMb) }
    var strongMode by remember { mutableStateOf(prefs.strongMode) }
    var captureRounds by remember { mutableStateOf(prefs.captureRounds) }
    var captureGapMs by remember { mutableStateOf(prefs.captureGapMs) }

    var rootHelp by remember { mutableStateOf(false) }
    var antiDebugHelp by remember { mutableStateOf(false) }
    var confirmAdd by remember { mutableStateOf(false) }
    var confirmRemove by remember { mutableStateOf(false) }

    fun toast(msg: String) = Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()

    fun persist() {
        prefs.outDir = outDir
        prefs.autoExport = autoExport
        prefs.keepTemp = keepTemp
        prefs.waitSeconds = waitSeconds
        prefs.maxScanMb = maxScanMb
        prefs.strongMode = strongMode
        prefs.captureRounds = captureRounds
        prefs.captureGapMs = captureGapMs
    }

    fun runDenyList(add: Boolean) {
        scope.launch {
            toast(if (add) (if (zh) "正在写入 DenyList…" else "Writing DenyList…") else (if (zh) "正在解除隐藏…" else "Removing…"))
            val (ok, msg) = magiskDenyList(prefs.lastPackage, add)
            toast(if (ok) msg else msg)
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
            kicker = "06 / SETTINGS",
            title = if (zh) "设置" else "Settings",
            body = if (zh) "所有参数只影响脱壳流程，不会修改目标应用。" else "Options affect the unpack flow only; targets are never modified."
        )

        /* 输出 */
        SectionTitle(if (zh) "输出" else "Output")
        ModernCard(title = if (zh) "落盘位置" else "Storage") {
            OutlinedTextField(
                value = outDir,
                onValueChange = { outDir = it; persist() },
                singleLine = true,
                label = { Text(if (zh) "输出目录（留空=仅应用沙箱）" else "Output dir (empty = sandbox only)") },
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(8.dp))
            GroupDivider()
            ToggleRow(
                if (zh) "自动导出到存储" else "Auto-export to storage",
                autoExport
            ) { autoExport = it; persist() }
            GroupDivider()
            ToggleRow(
                if (zh) "保留原始内存镜像" else "Keep raw memory images",
                keepTemp
            ) { keepTemp = it; persist() }
        }

        /* 采集 */
        SectionTitle(if (zh) "采集" else "Capture")
        ModernCard(title = if (zh) "扫描策略" else "Scan strategy") {
            UnpackStepper(
                if (zh) "加载等待" else "Wait for decryption",
                if (zh) "启动后等待壳解密的最长时间" else "Max time to wait for packer decryption",
                waitSeconds, "s", 3, 60, 1
            ) { waitSeconds = it; persist() }
            GroupDivider()
            UnpackStepper(
                if (zh) "扫描上限" else "Scan ceiling",
                if (zh) "单个进程最多镜像的内存字节数" else "Max memory bytes mirrored per process",
                maxScanMb, "MB", 64, 2048, 64
            ) { maxScanMb = it; persist() }
            GroupDivider()
            ToggleRow(
                if (zh) "强力捕获" else "Strong capture",
                strongMode
            ) { strongMode = it; persist() }
            if (strongMode) {
                GroupDivider()
                UnpackStepper(
                    if (zh) "捕获轮数" else "Capture rounds",
                    if (zh) "至少扫描几轮，轮数越多越稳" else "Minimum scan rounds; more is steadier",
                    captureRounds, if (zh) "轮" else "r", 1, 6, 1
                ) { captureRounds = it; persist() }
                GroupDivider()
                UnpackStepper(
                    if (zh) "轮询间隔" else "Poll interval",
                    if (zh) "每轮之间让目标继续解密" else "Let the target decrypt between rounds",
                    captureGapMs, "ms", 300, 3000, 100
                ) { captureGapMs = it; persist() }
            }
        }

        /* 对抗检测 */
        SectionTitle(if (zh) "对抗检测" else "Anti-detection")
        ModernCard(title = if (zh) "ROOT 隐藏" else "Root hiding") {
            NavRowSetting(
                if (zh) "ROOT 隐藏建议" else "Root hiding guide",
                "Magisk DenyList / Shamiko / KernelSU",
                if (zh) "查看" else "View"
            ) { rootHelp = true }
            GroupDivider()
            NavRowSetting(
                if (zh) "Magisk 隐藏目标" else "Hide target in Magisk",
                if (zh) "DenyList · 需要开启 Zygisk" else "DenyList · Zygisk required",
                if (zh) "执行" else "Apply"
            ) { confirmAdd = true }
            GroupDivider()
            NavRowSetting(
                if (zh) "解除目标隐藏" else "Unhide target",
                if (zh) "从 DenyList 中移除" else "Remove from DenyList",
                if (zh) "恢复" else "Restore"
            ) { confirmRemove = true }
            GroupDivider()
            NavRowSetting(
                if (zh) "反调试说明" else "Anti-debug notes",
                if (zh) "检测到 ptrace / Frida 特征时自动脉冲捕获" else "Pulse capture on ptrace / Frida traces",
                if (zh) "说明" else "Info"
            ) { antiDebugHelp = true }
        }

        /* 关于 */
        SectionTitle(if (zh) "关于" else "About")
        ModernCard(title = "DEXFORGE · SOMCP · v2.0.2") {
            Text(
                if (zh)
                    "多引擎 Android 脱壳工作台。读取目标进程内存，定位运行时解密后的 DEX，重算 SHA-1 与 Adler32 头部后输出，可直接交给 jadx / apktool。"
                else "Multi-engine Android unpack bench. Reads target memory, locates runtime-decrypted DEX, repairs SHA-1 / Adler32 headers for jadx / apktool.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(12.dp))
            MonoText(
                "${if (zh) "引擎" else "Engines"} ${EngineType.values().size}  ·  ${if (zh) "脚本" else "Scripts"} ${ScriptLibrary.ITEMS.size}  ·  ${if (zh) "壳特征" else "Signatures"} ${PackerDB.SIGS.size}",
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(6.dp))
            MonoText("ROOT REQUIRED · SELinux 需允许 su", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        /* 开源 / 社群 */
        SectionTitle(if (zh) "开源 / 社群" else "Open source")
        ModernCard(title = if (zh) "联系与仓库" else "Contact & repo") {
            NavRowSetting(if (zh) "开源作者" else "Author", "738631760", "QQ") {
                copy(context, "738631760", t.copied)
            }
            GroupDivider()
            NavRowSetting(if (zh) "官方交流群" else "Group", "925920038", "QQ") {
                copy(context, "925920038", t.copied)
            }
            GroupDivider()
            NavRowSetting(if (zh) "项目仓库" else "Repository", "github.com/xz2762862767/DEXFORGE", if (zh) "打开" else "Open") {
                openUrl(context, "https://github.com/xz2762862767/DEXFORGE")
            }
            GroupDivider()
            NavRowSetting(if (zh) "发布页面" else "Releases", "Releases · 最新 APK 与更新日志", if (zh) "打开" else "Open") {
                openUrl(context, "https://github.com/xz2762862767/DEXFORGE/releases")
            }
            GroupDivider()
            NavRowSetting(if (zh) "问题反馈" else "Issues", "识别遗漏 / 脱壳异常", if (zh) "打开" else "Open") {
                openUrl(context, "https://github.com/xz2762862767/DEXFORGE/issues")
            }
            GroupDivider()
            NavRowSetting(if (zh) "开源协议" else "License", "MIT License · 可自由修改与分发", "MIT") {
                copy(context, "MIT", t.copied)
            }
        }

        OutlinedButton(
            onClick = {
                prefs.reset()
                outDir = ""; autoExport = true; keepTemp = false
                waitSeconds = 12; maxScanMb = 512; strongMode = true
                captureRounds = 3; captureGapMs = 800
                toast(if (zh) "已恢复默认设置" else "Defaults restored")
            },
            modifier = Modifier.fillMaxWidth()
        ) { Text(if (zh) "恢复默认设置" else "Reset to defaults") }

        MonoText(
            if (zh) "本工具仅用于自有应用的安全研究、加固效果验证与授权测试。\n请勿用于破解他人应用或规避版权保护。"
            else "For security research, packer validation and authorised testing only.",
            maxLines = 4,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }

    if (rootHelp) {
        UnpackInfoDialog(
            title = "STEALTH",
            body = if (zh)
                "隐藏 ROOT 建议\n\nMagisk：\n1. 设置里开启 Zygisk\n2. 配置 DenyList，勾选目标应用及其子进程\n3. 安装 Shamiko（黑名单模式无需勾选 Enforce）\n\nKernelSU / APatch：\n在超级用户列表里对目标关闭“显示 ROOT”/ 使用隐藏功能\n\n隐藏后先强行停止目标，再回到工作台重新脱壳。"
            else
                "Hiding root\n\nMagisk:\n1. Enable Zygisk in settings\n2. Configure DenyList, check the target and its children\n3. Install Shamiko (blacklist mode needs no Enforce)\n\nKernelSU / APatch: hide root for the target in the superuser list.\n\nForce-stop the target after hiding, then re-run the unpack.",
            onDismiss = { rootHelp = false }
        )
    }

    if (antiDebugHelp) {
        UnpackInfoDialog(
            title = "CAPTURE",
            body = if (zh)
                "脉冲捕获怎么工作\n" +
                    "1. 启动后 120–500ms 内冻结目标，缩短反调试代码的运行窗口\n" +
                    "2. 每轮只冻结完成一次内存镜像，随后立刻恢复\n" +
                    "3. 默认 3 轮流式抓取；识别到反调试特征时自动提升到 4 轮、350ms 间隔\n" +
                    "4. 进程被杀会自动重启一次，抢在退出前抓取已解密的 DEX\n" +
                    "5. 壳若检测 ROOT 后拒绝解密，需要先在系统层隐藏 ROOT"
            else
                "Pulse capture\n" +
                    "1. Freeze the target 120–500ms after start to shrink the anti-debug window\n" +
                    "2. Freeze once per round to mirror memory, then resume immediately\n" +
                    "3. Default 3 rounds; anti-debug traces bump to 4 rounds / 350ms gap\n" +
                    "4. A killed process restarts once to grab decrypted DEX before exit\n" +
                    "5. If the packer refuses to decrypt after detecting root, hide root at system level first",
            onDismiss = { antiDebugHelp = false }
        )
    }

    if (confirmAdd) {
        AlertDialog(
            onDismissRequest = { confirmAdd = false },
            title = { Text("STEALTH") },
            text = {
                Text(
                    if (zh)
                        "将把当前目标应用加入 Magisk DenyList，让壳看不到 ROOT。\n\n需要 Magisk 已开启 Zygisk；部分设备还需要 Shamiko。\n执行后会强行停止目标应用，随后重新脱壳。"
                    else "Add the current target to the Magisk DenyList so the packer cannot see root.\n\nZygisk must be enabled; some devices also need Shamiko. The target will be force-stopped afterwards."
                )
            },
            confirmButton = {
                Button(onClick = { confirmAdd = false; runDenyList(true) }) { Text(if (zh) "执行" else "Apply") }
            },
            dismissButton = { TextButton(onClick = { confirmAdd = false }) { Text(if (zh) "取消" else "Cancel") } }
        )
    }

    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text("STEALTH") },
            text = { Text(if (zh) "确认从 DenyList 移除当前目标？重启应用后生效。" else "Remove the current target from DenyList? Takes effect after restart.") },
            confirmButton = {
                Button(onClick = { confirmRemove = false; runDenyList(false) }) { Text(if (zh) "恢复" else "Restore") }
            },
            dismissButton = { TextButton(onClick = { confirmRemove = false }) { Text(if (zh) "取消" else "Cancel") } }
        )
    }
}

@Composable
private fun NavRowSetting(
    title: String,
    desc: String,
    trailing: String,
    onClick: () -> Unit
) {
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = androidx.compose.ui.text.font.FontWeight.Medium)
            MonoText(desc, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
        }
        MonoText(trailing, color = MaterialTheme.colorScheme.primary)
    }
}
