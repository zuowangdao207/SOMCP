// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Android-side glue for the DEXFORGE core: sandbox dirs, bundled assets, the installed-app
// list and the console's persisted defaults. The core itself stays Android-free.
package com.soreverse.mcp.dexforge

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import java.io.File
import java.io.InputStream

/** Android-backed [DexEnv]: app sandbox dirs plus bundled Frida scripts under assets/dexforge/. */
class AndroidDexEnv(context: Context) : DexEnv {

    private val appContext = context.applicationContext

    override fun filesDir(): File = File(appContext.filesDir, "dexforge").apply { mkdirs() }

    override fun cacheDir(): File = File(appContext.cacheDir, "dexforge").apply { mkdirs() }

    override fun openAsset(name: String): InputStream = appContext.assets.open("dexforge/$name")
}

data class UnpackApp(
    val pkg: String,
    val label: String,
    val system: Boolean,
    val versionName: String,
    val apkPath: String
)

/** Launchable apps, the same set DEXFORGE's picker showed. */
object UnpackAppRepo {

    fun load(context: Context, includeSystem: Boolean = true, includeSelf: Boolean = false): List<UnpackApp> {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN, null).addCategory(Intent.CATEGORY_LAUNCHER)
        val self = context.packageName
        val seen = HashSet<String>()
        val out = ArrayList<UnpackApp>()
        for (ri in pm.queryIntentActivities(intent, 0)) {
            val ai = ri.activityInfo?.applicationInfo ?: continue
            val pkg = ai.packageName
            if (!includeSelf && pkg == self) continue
            if (!seen.add(pkg)) continue
            val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (system && !includeSystem) continue
            val label = runCatching { ai.loadLabel(pm).toString() }.getOrDefault(pkg)
            val version = runCatching { pm.getPackageInfo(pkg, 0).versionName.orEmpty() }.getOrDefault("")
            out.add(UnpackApp(pkg, label, system, version, ai.sourceDir.orEmpty()))
        }
        return out.sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.label })
    }

    /** Resolves a package to its base APK without going through `su`. */
    fun apkPath(context: Context, pkg: String): String = runCatching {
        context.packageManager.getApplicationInfo(pkg, 0).sourceDir.orEmpty()
    }.getOrDefault("")
}

/**
 * Console defaults. MCP calls always pass their own arguments; this only keeps the manual UI
 * from resetting every knob on each launch.
 */
class UnpackPrefs(context: Context) {

    private val sp = context.applicationContext
        .getSharedPreferences("dexforge_unpack", Context.MODE_PRIVATE)

    var lastPackage: String
        get() = sp.getString("last_package", "") ?: ""
        set(v) { sp.edit().putString("last_package", v).apply() }

    var lastLabel: String
        get() = sp.getString("last_label", "") ?: ""
        set(v) { sp.edit().putString("last_label", v).apply() }

    var engine: String
        get() = sp.getString("engine", "auto") ?: "auto"
        set(v) { sp.edit().putString("engine", v).apply() }

    var strongMode: Boolean
        get() = sp.getBoolean("strong_mode", true)
        set(v) { sp.edit().putBoolean("strong_mode", v).apply() }

    var waitSeconds: Int
        get() = sp.getInt("wait_seconds", 12)
        set(v) { sp.edit().putInt("wait_seconds", v).apply() }

    var captureRounds: Int
        get() = sp.getInt("capture_rounds", 3)
        set(v) { sp.edit().putInt("capture_rounds", v).apply() }

    var captureGapMs: Int
        get() = sp.getInt("capture_gap_ms", 800)
        set(v) { sp.edit().putInt("capture_gap_ms", v).apply() }

    var maxScanMb: Int
        get() = sp.getInt("max_scan_mb", 512)
        set(v) { sp.edit().putInt("max_scan_mb", v).apply() }

    var keepTemp: Boolean
        get() = sp.getBoolean("keep_temp", false)
        set(v) { sp.edit().putBoolean("keep_temp", v).apply() }

    var autoExport: Boolean
        get() = sp.getBoolean("auto_export", true)
        set(v) { sp.edit().putBoolean("auto_export", v).apply() }

    var outDir: String
        get() = sp.getString("out_dir", "") ?: ""
        set(v) { sp.edit().putString("out_dir", v).apply() }

    var fridaScript: String
        get() = sp.getString("frida_script", "") ?: ""
        set(v) { sp.edit().putString("frida_script", v).apply() }

    var includeSystemApps: Boolean
        get() = sp.getBoolean("include_system_apps", false)
        set(v) { sp.edit().putBoolean("include_system_apps", v).apply() }

    fun toConfig(): DexConfig = DexConfig().also {
        it.strongMode = strongMode
        it.waitSeconds = waitSeconds
        it.captureRounds = captureRounds
        it.captureGapMs = captureGapMs
        it.maxScanMb = maxScanMb
        it.keepTemp = keepTemp
        it.outDir = outDir
        it.fridaScript = fridaScript
        it.autoExport = autoExport
    }

    /** Restore every tunable to the built-in defaults (keeps last target/app selection). */
    fun reset() {
        sp.edit()
            .putString("engine", "auto")
            .putBoolean("strong_mode", true)
            .putInt("wait_seconds", 12)
            .putInt("capture_rounds", 3)
            .putInt("capture_gap_ms", 800)
            .putInt("max_scan_mb", 512)
            .putBoolean("keep_temp", false)
            .putBoolean("auto_export", true)
            .putString("out_dir", "")
            .putString("frida_script", "")
            .apply()
    }
}
