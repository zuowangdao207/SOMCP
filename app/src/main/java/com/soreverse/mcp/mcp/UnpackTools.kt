// SPDX-License-Identifier: AGPL-3.0-or-later
//
// DEXFORGE unpack tools, exposed over SOMCP's MCP server.
//
// Core (com.soreverse.mcp.dexforge) is DEXFORGE's Java pipeline with the UI, SharedPreferences
// and static log bus stripped out. This file is the only Android-aware glue: it turns MCP
// JSON arguments into DexConfig, submits an async job, and reports job state back as JSON.
//
// Wire-up in ToolCatalog.kt:
//     val ALL: List<ToolHandler> = listOf(...) + UnpackTools.handlers()
// and in ToolCatalogPresentation.categoryDescriptions(): add the "unpack" entry.
package com.soreverse.mcp.mcp

import com.soreverse.mcp.core.bool
import com.soreverse.mcp.core.err
import com.soreverse.mcp.core.intValue
import com.soreverse.mcp.core.ok
import com.soreverse.mcp.core.str
import com.soreverse.mcp.dexforge.AndroidDexEnv
import com.soreverse.mcp.dexforge.DexCarver
import com.soreverse.mcp.dexforge.DexConfig
import com.soreverse.mcp.dexforge.DexEnv
import com.soreverse.mcp.dexforge.DexJobManager
import com.soreverse.mcp.dexforge.DexRunner
import com.soreverse.mcp.dexforge.DexText
import com.soreverse.mcp.dexforge.DexTarget
import com.soreverse.mcp.dexforge.EngineType
import com.soreverse.mcp.dexforge.FridaEngine
import com.soreverse.mcp.dexforge.PackerDB
import com.soreverse.mcp.dexforge.FreezeGuard
import com.soreverse.mcp.dexforge.PackerDetector
import com.soreverse.mcp.dexforge.RootShell
import com.soreverse.mcp.dexforge.ScriptLibrary
import com.soreverse.mcp.dexforge.Shell
import com.soreverse.mcp.dexforge.UnpackAppRepo
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

object UnpackTools {

    private const val CATEGORY = "unpack"

    fun handlers(): List<ToolHandler> = listOf(
        detect, run, status, cancel, list, artifacts, targets, prune, resume, packerDb, engines, scripts
    )

    private fun envOf(ctx: ToolContext): DexEnv = AndroidDexEnv(ctx.context)

    /* ── unpack_detect ─────────────────────────────────────────────── */

    private val detect = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_detect",
            "【加固识别】静态识别目标 APK 的加固厂商与置信度（厂商指纹 / 原生库字符串 / DEX 结构 / 高熵资源 / 行为特征），无需启动目标进程",
            "Static packer fingerprint for a target APK: vendor fingerprints, native-lib strings, DEX structure, high-entropy assets and loader behaviour. Does not start the target process.",
            CATEGORY,
            ToolClass.CORE
        ) {
            objectSchema(
                props {
                    "package" str "Target package name, e.g. com.example.app"
                    "apkPath" str "Optional explicit APK path; resolved via `pm path` when omitted"
                }
            )
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val pkg = args.str("package").trim()
            val apkPathArg = args.str("apkPath").trim()
            if (pkg.isEmpty() && apkPathArg.isEmpty()) {
                return err("PACKAGE_REQUIRED", "either package or apkPath is required", "package")
            }
            if (pkg.isNotEmpty() && !DexText.isPackage(pkg)) {
                return err("INVALID_PACKAGE", "package must be a plain Android package name", "package", pkg)
            }
            val env = envOf(ctx)
            // package 优先反查安装路径；未给 package 时直接用传入的 apkPath 走文件扫描。
            val apkPath = apkPathArg.ifBlank { if (pkg.isNotEmpty()) Shell.pmPath(pkg) else "" }
            val r = PackerDetector.detect(env, pkg, apkPath)
            return ok(
                JSONObject()
                    .put("package", pkg.ifBlank { JSONObject.NULL })
                    .put("apkPath", apkPath)
                    .put("packer", packerJson(r))
            )
        }
    }

    /* ── unpack_run ────────────────────────────────────────────────── */

    private val run = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_run",
            "【脱壳入口】提交一次 DEX 脱壳任务（异步，立即返回 jobId）。engine=auto 智能一键 / map 内存映射 / deep 深度扫描 / files 私有目录 / vdex / apk 静态 / so 壳库转储 / frida 脚本。进度用 unpack_status 轮询",
            "Submit an async DEX-unpack job and return a jobId immediately. engine: auto | map | deep | files | vdex | apk | so | frida. Poll with unpack_status; abort with unpack_cancel.",
            CATEGORY,
            ToolClass.CORE
        ) {
            objectSchema(
                props {
                    "package" str "Target package name"
                    "label" str "Optional display label for reports"
                    "engine".oneOf(
                        "Unpack engine (default auto)",
                        "auto", "map", "deep", "files", "vdex", "apk", "so", "frida"
                    )
                    "waitSeconds" int "Seconds to wait for late decryption (3..120, default 12)"
                    "captureRounds" int "Freeze/mirror rounds in strong mode (1..6, default 3)"
                    "captureGapMs" int "Gap between rounds in ms (200..3000, default 800)"
                    "maxScanMb" int "Memory scan ceiling in MB (64..4096, default 512)"
                    "strongMode" bool "Multi-round pulse capture against anti-debug shells (default true)"
                    "keepTemp" bool "Keep raw memory segments next to the DEX output (default false)"
                    "outDir" str "Optional root-export dir, e.g. /sdcard/DEXFORGE. Empty keeps output in the app sandbox"
                    "fridaScript" str "Force a bundled Frida script, e.g. 03_packer_360.js (engine=frida)"
                }
            )
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val pkg = args.str("package").trim()
            if (pkg.isEmpty()) return err("PACKAGE_REQUIRED", "package is required", "package")
            if (!DexText.isPackage(pkg)) {
                return err("INVALID_PACKAGE", "package must be a plain Android package name", "package", pkg)
            }
            val type = EngineType.fromCode(args.str("engine", "auto"))
                ?: return err("UNKNOWN_ENGINE", "engine must be one of ${EngineType.codes().joinToString()}", "engine", args.str("engine"))

            // Fail fast instead of burning a job on a typo: without root, `pm path` cannot see
            // packages hidden by package visibility either, so a blank path means "not installed".
            val apk = UnpackAppRepo.apkPath(ctx.context, pkg).ifBlank { Shell.pmPath(pkg) }
            if (apk.isBlank() && !RootShell.isRoot()) {
                return err("PACKAGE_NOT_FOUND", "no installed package named $pkg", "package", pkg)
            }

            val cfg = DexConfig().apply {
                strongMode = args.bool("strongMode", true)
                captureRounds = args.intValue("captureRounds", 3)
                captureGapMs = args.intValue("captureGapMs", 800)
                waitSeconds = args.intValue("waitSeconds", 12)
                maxScanMb = args.intValue("maxScanMb", 512)
                keepTemp = args.bool("keepTemp", false)
                outDir = args.str("outDir")
                fridaScript = args.str("fridaScript")
                autoExport = outDir.isNotBlank()
            }

            val job = try {
                DexJobManager.submit(envOf(ctx), DexTarget(pkg, args.str("label")), type, cfg)
            } catch (e: IllegalStateException) {
                return err("SERVER_BUSY", e.message ?: "another unpack job is running")
            }
            val nextActions = JSONArray().put("Call unpack_status with this jobId to follow progress.")
            // engine=apk 只做静态提取，加固包只能拿到壳 DEX；检测出加固时显式提示换
            // auto/deep 走内存捕获，避免用户误以为产出的 4 类壳 DEX 就是明文。
            val detection = runCatching {
                PackerDetector.detect(envOf(ctx), pkg, apk)
            }.getOrNull()
            if (type.name.equals("apk", ignoreCase = true) &&
                detection != null && detection.confidence >= 50
            ) {
                nextActions.put(
                    "Static APK extraction returns only the shell DEX on a hardened package; " +
                        "for the real DEX re-run unpack_run with engine=auto or engine=deep."
                )
            }
            return ok(
                JSONObject()
                    .put("jobId", job.id)
                    .put("package", job.pkg)
                    .put("engine", type.name.lowercase())
                    .put("state", job.state)
                    .put("nextActions", nextActions)
            )
        }
    }

    /* ── unpack_status ─────────────────────────────────────────────── */

    private val status = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_status",
            "查询脱壳任务状态：state / 耗时 / 日志尾部 / 产出摘要（DEX 数量、大小、SHA-256、来源内存段、壳库 SO 路径）",
            "Poll an unpack job: state, elapsed time, log tail and the result summary (DEX count, sizes, SHA-256, source region, dumped packer SOs).",
            CATEGORY,
            ToolClass.CORE
        ) {
            objectSchema(
                props {
                    "jobId" str "Job id from unpack_run. Empty or 'active' targets the running job"
                    "logLines" int "How many trailing log lines to return (default 60, 0 = none)"
                    "logCursor" int "Absolute log sequence from a previous call: returns only newer lines and a new cursor. Overrides logLines"
                    "includeDex" bool "Include the per-DEX table in the response (default false)"
                }
            )
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val job = resolveJob(args.str("jobId"))
                ?: return err("JOB_NOT_FOUND", "no such job (or no job is running)", "jobId", args.str("jobId"))
            val out = JSONObject()
                .put("jobId", job.id)
                .put("package", job.pkg)
                .put("label", job.label)
                .put("engine", job.engineCode)
                .put("state", job.state)
                .put("elapsedMs", job.elapsedMs())
                .put("logLines", job.lineCount())
            if (job.error.isNotEmpty()) out.put("error", job.error)

            out.put("stage", job.stage)
                .put("stageCurrent", job.stageCurrent)
                .put("stageTotal", job.stageTotal)

            val cursor = args.optLong("logCursor", -1L)
            if (cursor >= 0) {
                out.put("log", JSONArray(job.linesFrom(cursor)))
                    .put("logGap", job.logGap(cursor))
            } else {
                val lines = args.intValue("logLines", 60)
                if (lines > 0) out.put("log", JSONArray(job.tail(lines)))
            }
            out.put("logCursor", job.logSeq())

            val r = job.result
            if (r != null) {
                out.put("result", resultJson(r, args.bool("includeDex", false)))
            }
            if (job.active()) {
                out.put("nextActions", JSONArray(listOf("Poll unpack_status again, or unpack_cancel to abort.")))
            }
            return ok(out)
        }
    }

    /* ── unpack_cancel ─────────────────────────────────────────────── */

    private val cancel = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_cancel",
            "取消正在运行的脱壳任务（已冻结的目标进程会被恢复）",
            "Cancel a running unpack job. A frozen target process is resumed before the job unwinds.",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            objectSchema(props { "jobId" str "Job id from unpack_run. Empty cancels the running job" })
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val job = resolveJob(args.str("jobId"))
                ?: return err("JOB_NOT_FOUND", "no such job (or no job is running)", "jobId", args.str("jobId"))
            val requested = DexJobManager.cancel(job.id)
            return ok(JSONObject().put("jobId", job.id).put("cancelRequested", requested).put("state", job.state))
        }
    }

    /* ── unpack_list ───────────────────────────────────────────────── */

    private val list = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_list",
            "列出脱壳任务（最近的在前）",
            "List unpack jobs, newest first.",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            SchemaBuilder.emptyObject()
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val arr = JSONArray()
            for (j in DexJobManager.list()) {
                arr.put(
                    JSONObject()
                        .put("jobId", j.id)
                        .put("package", j.pkg)
                        .put("engine", j.engineCode)
                        .put("state", j.state)
                        .put("elapsedMs", j.elapsedMs())
                        .put("dexCount", j.result?.dexes?.size ?: 0)
                )
            }
            return ok(JSONObject().put("jobs", arr).put("active", DexJobManager.active()?.id ?: JSONObject.NULL))
        }
    }

    /* ── unpack_artifacts ──────────────────────────────────────────── */

    private val artifacts = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_artifacts",
            "列出脱壳产出的文件（classes_NN.dex / so/ / report.txt）。action=report 直接返回报告全文；路径可直接喂给 so_open / apk_analyze",
            "List the files a finished job produced (classes_NN.dex, so/, report.txt). action=report returns report.txt verbatim. Paths can be fed straight into so_open / apk_analyze.",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            objectSchema(
                props {
                    "jobId" str "Job id from unpack_run"
                    "action".oneOf("list (default) | report", "list", "report")
                }
            )
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val job = resolveJob(args.str("jobId"))
                ?: return err("JOB_NOT_FOUND", "no such job", "jobId", args.str("jobId"))
            val r = job.result ?: return err("JOB_NOT_FINISHED", "job ${job.id} is ${job.state}", "jobId", job.id)
            val dir = File(r.outDir)
            if (!dir.isDirectory) return err("OUTPUT_MISSING", "output dir ${r.outDir} is gone", "jobId", job.id)

            if (args.str("action", "list") == "report") {
                val report = File(dir, "report.txt")
                if (!report.isFile) return err("REPORT_MISSING", "report.txt not found in ${r.outDir}", "jobId", job.id)
                return ok(JSONObject().put("jobId", job.id).put("report", report.readText()))
            }

            val files = JSONArray()
            dir.walkTopDown().maxDepth(2).filter { it.isFile }.sortedBy { it.name }.forEach {
                files.put(
                    JSONObject()
                        .put("name", it.name)
                        .put("path", it.absolutePath)
                        .put("size", it.length())
                        .put("kind", if (it.name.endsWith(".dex")) "dex" else if (it.name.endsWith(".so")) "so" else "other")
                )
            }
            return ok(
                JSONObject()
                    .put("jobId", job.id)
                    .put("outDir", r.outDir)
                    .put("destDir", r.destDir)
                    .put("exported", r.exported)
                    .put("files", files)
            )
        }
    }

    /* ── unpack_targets ────────────────────────────────────────────── */

    private val targets = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_targets",
            "列出可脱壳的目标应用（launcher 应用，含版本号与 APK 路径），用于挑选 package 参数",
            "List launchable target apps with version and APK path, so a client can pick the package argument.",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            objectSchema(
                props {
                    "includeSystem" bool "Include system apps (default false)"
                    "filter" str "Case-insensitive substring matched against label and package"
                    "limit" int "Maximum entries (default 200)"
                }
            )
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val filter = args.str("filter").trim()
            val limit = args.intValue("limit", 200).coerceIn(1, 2000)
            val apps = UnpackAppRepo.load(ctx.context, args.bool("includeSystem", false))
                .asSequence()
                .filter {
                    filter.isEmpty() ||
                        it.label.contains(filter, ignoreCase = true) ||
                        it.pkg.contains(filter, ignoreCase = true)
                }
                .take(limit)
                .map {
                    JSONObject()
                        .put("package", it.pkg)
                        .put("label", it.label)
                        .put("system", it.system)
                        .put("versionName", it.versionName)
                        .put("apkPath", it.apkPath)
                }
                .toList()
            return ok(JSONObject().put("apps", JSONArray(apps)).put("count", apps.size))
        }
    }

    /* ── unpack_prune ──────────────────────────────────────────────── */

    private val prune = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_prune",
            "清理脱壳产出：action=outputs 删除每个包最旧的输出目录（保留 keep 个），action=job 删除指定任务的输出",
            "Prune unpack output: action=outputs deletes the oldest output dirs per package (keeping `keep`), action=job deletes one job's output.",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            objectSchema(
                props {
                    "action".oneOf("outputs (default) | job", "outputs", "job")
                    "keep" int "Newest output dirs to keep per package (action=outputs, default 2)"
                    "jobId" str "Job id (action=job)"
                }
            )
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val env = envOf(ctx)
            return when (args.str("action", "outputs")) {
                "job" -> {
                    val job = resolveJob(args.str("jobId"))
                        ?: return err("JOB_NOT_FOUND", "no such job", "jobId", args.str("jobId"))
                    if (job.active()) return err("JOB_RUNNING", "job ${job.id} is still ${job.state}", "jobId", job.id)
                    ok(JSONObject().put("jobId", job.id).put("deleted", DexJobManager.deleteOutput(job)))
                }

                else -> {
                    val keep = args.intValue("keep", 2).coerceIn(0, 100)
                    val removed = DexJobManager.pruneOutputs(env.filesDir(), keep)
                    ok(JSONObject().put("removed", removed).put("keptPerPackage", keep).put("root", env.filesDir().absolutePath))
                }
            }
        }
    }

    /* ── unpack_packer_db ──────────────────────────────────────────── */

    private val packerDb = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_packer_db",
            "壳库：各厂商加固的保护层、DEX 还原位置、推荐脱壳链路、专属等待时间与深度扫描建议",
            "Packer playbook: protection layers, where each vendor restores DEX, recommended unpack chain, extra wait and deep-scan preference.",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            objectSchema(
                props {
                    "action".oneOf("list (default) | get", "list", "get")
                    "name" str "Vendor name for action=get, e.g. 360 加固 / 梆梆安全 / PairIP"
                }
            )
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val want = args.str("name").trim()
            val arr = JSONArray()
            for (s in PackerDB.SIGS) {
                if (want.isNotEmpty() && !s.name.contains(want, ignoreCase = true) &&
                    !s.vendor.contains(want, ignoreCase = true)
                ) continue
                arr.put(
                    JSONObject()
                        .put("name", s.name)
                        .put("vendor", s.vendor)
                        .put("category", s.category)
                        .put("layers", JSONArray(s.layers.toList()))
                        .put("recovery", s.recovery)
                        .put("difficulty", s.difficulty)
                        .put("script", s.script)
                        .put("note", s.note)
                        .put("extraWait", s.extraWait)
                        .put("preferDeep", s.preferDeep)
                        .put("files", JSONArray(s.files.toList()))
                        .put("classes", JSONArray(s.classes.toList()))
                )
            }
            if (want.isNotEmpty() && arr.length() == 0) {
                return err("PACKER_NOT_FOUND", "no packer entry matching $want", "name", want)
            }
            return ok(JSONObject().put("packers", arr).put("count", arr.length()))
        }
    }

    /* ── unpack_resume ─────────────────────────────────────────────── */

    private val resume = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_resume",
            "解除脱壳遗留的进程冻结：任务被强杀或设备重启后，目标进程可能仍停在 SIGSTOP，本工具补发 SIGCONT（需 root）",
            "Send SIGCONT to processes left frozen by an interrupted unpack run (needs root).",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            SchemaBuilder.emptyObject()
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            if (!RootShell.isRoot()) return err("ROOT_REQUIRED", "root is required to resume a frozen process")
            val n = FreezeGuard.resumeAll(envOf(ctx))
            return ok(JSONObject().put("resumed", n))
        }
    }

    /* ── unpack_engines ────────────────────────────────────────────── */

    private val engines = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_engines",
            "列出可用脱壳引擎及其做法说明",
            "List the available unpack engines and what each one does.",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            SchemaBuilder.emptyObject()
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            val arr = JSONArray()
            for (t in EngineType.values()) {
                arr.put(
                    JSONObject()
                        .put("engine", t.name.lowercase())
                        .put("code", t.code)
                        .put("title", t.title)
                        .put("description", t.desc)
                        .put("needsRoot", t.root)
                        .put("needsLaunch", t.needsLaunch)
                )
            }
            return ok(JSONObject().put("engines", arr))
        }
    }

    /* ── unpack_scripts ────────────────────────────────────────────── */

    private val scripts = object : ToolHandler {
        override val meta = ToolMeta(
            "unpack_scripts",
            "内置 Frida 脱壳脚本：列出，或读取某个脚本源码（可另存到 hook_script 复用）",
            "Bundled Frida unpack scripts: list them, or read one script's source (save it into hook_script to reuse it).",
            CATEGORY,
            ToolClass.EXTRA
        ) {
            objectSchema(
                props {
                    "action".oneOf("list (default) | get", "list", "get")
                    "name" str "Asset name for action=get, e.g. 03_packer_360.js"
                }
            )
        }

        override fun handle(ctx: ToolContext, args: JSONObject): JSONObject {
            if (args.str("action", "list") == "get") {
                val name = args.str("name").trim()
                if (name.isEmpty()) return err("NAME_REQUIRED", "name is required for action=get", "name")
                val known = ScriptLibrary.ITEMS.any { it.asset == name }
                if (!known) return err("SCRIPT_NOT_FOUND", "no bundled script named $name", "name", name)
                val src = FridaEngine.readAsset(envOf(ctx), name)
                if (src.isEmpty()) return err("SCRIPT_READ_FAILED", "asset dexforge/scripts/$name is missing from the APK", "name", name)
                return ok(JSONObject().put("name", name).put("source", src))
            }
            val arr = JSONArray()
            for (i in ScriptLibrary.ITEMS) {
                arr.put(
                    JSONObject()
                        .put("name", i.asset)
                        .put("title", i.title)
                        .put("tag", i.tag)
                        .put("description", i.desc)
                )
            }
            return ok(JSONObject().put("scripts", arr))
        }
    }

    /* ── helpers ───────────────────────────────────────────────────── */

    private fun resolveJob(jobId: String): DexJobManager.Job? =
        if (jobId.isBlank() || jobId == "active") DexJobManager.active() else DexJobManager.get(jobId)

    private fun packerJson(p: PackerDetector.Result): JSONObject {
        val o = JSONObject()
            .put("detected", p.detected)
            .put("custom", p.custom)
            .put("name", p.name)
            .put("vendor", p.vendor)
            .put("category", p.category)
            .put("confidence", p.confidence)
            .put("score", p.score)
            .put("difficulty", p.difficulty)
            .put("antiDebug", p.antiDebug)
            .put("script", p.script)
            .put("note", p.note)
            .put("apkCount", p.apkCount)
            .put("hits", JSONArray(p.hits))
            .put("evidence", JSONArray(p.evidence))
        p.sig?.let {
            o.put("layers", JSONArray(it.layers.toList()))
                .put("recovery", it.recovery)
                .put("extraWait", it.extraWait)
                .put("preferDeep", it.preferDeep)
        }
        return o
    }

    private fun resultJson(r: DexRunner.Result, includeDex: Boolean): JSONObject {
        val o = JSONObject()
            .put("package", r.pkg)
            .put("engine", r.engine)
            .put("apkPath", r.apkPath)
            .put("outDir", r.outDir)
            .put("destDir", r.destDir)
            .put("exported", r.exported)
            .put("cancelled", r.cancelled)
            .put("root", r.root)
            .put("pids", r.pids)
            .put("regions", r.regions)
            .put("cdex", r.cdex)
            .put("scannedMb", r.scannedBytes / 1048576)
            .put("dexCount", r.dexes.size)
            .put("validDexCount", r.dexes.count { it.likelyValid })
            .put("dexBytes", r.totalBytes())
            .put("durationMs", (r.finished - r.started).coerceAtLeast(0))
            .put("libs", JSONArray(r.libs))
        if (r.error.isNotEmpty()) o.put("error", r.error)
        r.packer?.let { o.put("packer", packerJson(it)) }
        if (includeDex) {
            val arr = JSONArray()
            for (d in r.dexes) arr.put(dexJson(d))
            o.put("dexes", arr)
        }
        return o
    }

    private fun dexJson(d: DexCarver.Dex): JSONObject = JSONObject()
        .put("name", d.file?.name ?: JSONObject.NULL)
        .put("path", d.file?.absolutePath ?: JSONObject.NULL)
        .put("size", d.size)
        .put("classes", d.classes)
        .put("version", d.version)
        .put("sha256", d.sha256)
        .put("source", d.source)
        .put("repaired", d.repaired)
        .put("likelyValid", d.likelyValid)
        .put("validity", d.validity)
}
