package com.soreverse.mcp.dexforge;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Unpack pipeline orchestrator.
 *
 * Ported from DEXFORGE's {@code Runner}, with three changes that make it MCP-callable:
 *   1. no static UI log bus / SharedPreferences — everything arrives as arguments;
 *   2. no Android Context — file access goes through {@link DexEnv};
 *   3. cooperative cancellation via {@link DexCancel}, so a job can be aborted mid-scan.
 */
public final class DexRunner {

    public static final class Result {
        public String pkg = "";
        public String label = "";
        public String engine = "";
        public String apkPath = "";
        public String outDir = "";
        public String destDir = "";
        public PackerDetector.Result packer;
        public final List<DexCarver.Dex> dexes = new ArrayList<DexCarver.Dex>();
        public final List<String> libs = new ArrayList<String>();
        public int pids;
        public int regions;
        public int cdex;
        public long scannedBytes;
        public long started;
        public long finished;
        public String error = "";
        public boolean root;
        public boolean exported;
        public boolean cancelled;

        public long totalBytes() {
            long n = 0;
            for (DexCarver.Dex d : dexes) n += d.size;
            return n;
        }

        public String prettyTotal() {
            long n = totalBytes();
            if (n >= 1024L * 1024 * 1024) return String.format(Locale.US, "%.2f GB", n / 1073741824.0);
            if (n >= 1024 * 1024) return String.format(Locale.US, "%.1f MB", n / 1048576.0);
            return (n / 1024) + " KB";
        }

        public String prettyDuration() {
            long ms = Math.max(0, finished - started);
            long s = ms / 1000;
            return s >= 60 ? (s / 60) + "m " + (s % 60) + "s" : s + "s";
        }
    }

    private DexRunner() {}

    /** Convenience overload for callers without a progress sink. */
    public static Result execute(DexEnv env, DexTarget target, EngineType type,
                                 DexConfig cfg, DexLog log, DexCancel cancel) {
        return execute(env, target, type, cfg, log, DexControl.of(cancel));
    }

    public static Result execute(DexEnv env, DexTarget target, EngineType type,
                                 DexConfig cfg, DexLog log, DexControl control) {
        long t0 = System.currentTimeMillis();
        Result r = new Result();
        r.started = t0;
        r.pkg = target.pkg;
        r.label = target.label;
        r.engine = type.title;

        // Everything below interpolates the package name into `su -c` commands.
        if (!DexText.isPackage(target.pkg)) {
            log.err("非法包名，已拒绝执行: " + DexText.ellipsize(String.valueOf(target.pkg), 64));
            r.error = "非法包名";
            r.finished = System.currentTimeMillis();
            return r;
        }

        log.raw("════════════════════════════════════");
        log.info("目标  " + target.label + "  (" + target.pkg + ")");
        log.info("引擎  " + type.title + "  [" + type.code + "]");

        // A previous run that was killed mid-freeze may have left the target SIGSTOPped.
        int rescued = FreezeGuard.resumeAll(env);
        if (rescued > 0) log.warn("已恢复上次异常中断遗留的冻结进程 " + rescued + " 个");

        if (type.root && !RootShell.isRoot()) {
            log.err("ROOT 权限不可用，无法读取目标进程内存");
            r.error = "ROOT 未授权";
            r.finished = System.currentTimeMillis();
            return r;
        }
        r.root = true;

        String apkPath = Shell.pmPath(target.pkg);
        r.apkPath = apkPath;
        if (apkPath.length() == 0) {
            log.warn("无法解析 APK 路径（应用可能已卸载）");
        }

        stage(control, "detect", 0, 1);
        PackerDetector.Result pack = PackerDetector.detect(env, target.pkg, apkPath);
        stage(control, "detect", 1, 1);
        r.packer = pack;
        if (pack.detected) {
            log.warn("加固识别  " + pack.name + "  ·  " + pack.category + "  ·  "
                    + pack.confidence + "%" + (pack.custom ? "  ·  自研壳" : ""));
            if (!pack.hits.isEmpty()) log.info("命中特征  " + DexText.join(pack.hits, ", "));
            if (!pack.evidence.isEmpty()) log.info("检测依据  " + DexText.join(pack.evidence, " · "));
        } else {
            log.info("加固识别  " + pack.name + "，按未加固流程处理");
        }

        String stamp = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        File outDir = new File(env.filesDir(), "dexforge/" + safeDir(target.pkg) + "/" + stamp);
        outDir.mkdirs();
        r.outDir = outDir.getAbsolutePath();
        if (control != null) control.outputDir(r.outDir);

        final DexCarver.Sink sink = new DexCarver.Sink(outDir);
        final ProcessUtil.Log procLog = new ProcessUtil.Log() {
            @Override public void line(String s) { log.raw(s); }
        };

        try {
            if (type == EngineType.AUTO) {
                auto(env, target, pack, cfg, sink, r, log, procLog, control);
            } else if (type == EngineType.MAP) {
                stage(control, "launch", 0, 1);
            List<Integer> ids = ProcessUtil.launch(target.pkg, launchSettle(cfg, pack), procLog);
                if (!ids.isEmpty()) captureRounds(env, target.pkg, false, cfg, sink, r, log, pack.antiDebug ? 1 : 0, control);
            } else if (type == EngineType.DEEP) {
                stage(control, "launch", 0, 1);
            List<Integer> ids = ProcessUtil.launch(target.pkg, launchSettle(cfg, pack), procLog);
                if (!ids.isEmpty()) captureRounds(env, target.pkg, true, cfg, sink, r, log, pack.antiDebug ? 1 : 0, control);
            } else if (type == EngineType.FILES) {
                extractFiles(env, target.pkg, sink, log, control);
            } else if (type == EngineType.VDEX) {
                extractVdex(env, apkPath, sink, log, control);
            } else if (type == EngineType.APK) {
                extractApk(env, target.pkg, apkPath, sink, log, control);
            } else if (type == EngineType.SO) {
                dumpLibs(env, target, cfg, r, log, procLog, control);
            } else if (type == EngineType.FRIDA) {
                frida(env, target, cfg, sink, r, log, procLog, control);
            }
        } catch (CancelledException ce) {
            r.cancelled = true;
            log.warn("任务已取消");
            // Drop the interrupt so the report / export stage can still run and the caller
            // keeps whatever was already carved.
            Thread.interrupted();
        } catch (Throwable e) {
            log.err("运行异常: " + e);
            r.error = "运行异常: " + e.getMessage();
        }

        stage(control, "finalize", 0, 1);
        finalizeDexes(sink);
        stage(control, "finalize", 1, 1);
        r.dexes.addAll(sink.items);
        r.cdex = sink.cdex;
        r.scannedBytes = sink.scanned;

        // 计时必须在写报告之前落盘：旧实现先 writeReport 再赋 finished，
        // report.txt 的 prettyDuration 读到 finished==0，所有任务 duration 都显示 0s。
        r.finished = System.currentTimeMillis();

        stage(control, "report", 0, 1);
        writeReport(r, stamp);
        export(r, cfg, stamp);
        stage(control, "done", 1, 1);
        log.raw("────────────────────────────────────");
        if (r.dexes.isEmpty()) {
            log.err("未提取到 DEX · 建议改用「深度内存扫描」或核对加固厂商");
        } else {
            log.ok("完成 · " + r.dexes.size() + " 个 DEX · " + r.prettyTotal()
                    + " · 用时 " + r.prettyDuration());
            if (r.destDir.length() > 0) log.info("输出  " + r.destDir);
        }
        log.raw("════════════════════════════════════");
        return r;
    }

    /** Thrown to unwind the pipeline when the caller cancels. */
    static final class CancelledException extends RuntimeException {
        CancelledException() { super("cancelled"); }
    }

    private static DexCarver.Log carver(final DexLog log) {
        return new DexCarver.Log() {
            @Override public void line(String s) { log.raw(s); }
        };
    }

    private static ProcessUtil.Log procLog(final DexLog log) {
        return new ProcessUtil.Log() {
            @Override public void line(String s) { log.raw(s); }
        };
    }

    private static void checkCancel(DexControl control) {
        if (control != null && control.cancelled()) throw new CancelledException();
    }

    private static void stage(DexControl control, String name, long current, long total) {
        if (control != null) control.stage(name, current, total);
    }

    /**
     * Decryption window. Enterprise shells in the packer DB ask for extra seconds; upstream
     * computed this value but never called it, so every shell got the plain setting.
     */
    private static int waitSecs(DexConfig cfg, PackerDetector.Result pack) {
        int base = cfg.safeWaitSeconds();
        if (pack != null && pack.detected) {
            if (pack.sig != null) base += pack.sig.extraWait;
            else base += 4; // self-developed shells usually decrypt a bit later
        }
        return base;
    }

    private static int launchSettle(DexConfig cfg, PackerDetector.Result pack) {
        if (!cfg.strongMode) return 0;
        return (pack != null && pack.antiDebug) ? 120 : 500;
    }

    /* ------------------------------------------------------------------ */
    /* strategies                                                          */
    /* ------------------------------------------------------------------ */

    private static void auto(DexEnv env, DexTarget t, PackerDetector.Result pack, DexConfig cfg,
                             DexCarver.Sink sink, Result r, DexLog log, ProcessUtil.Log plog,
                             DexControl control) {
        boolean packed = pack != null && pack.detected;
        if (!packed) {
            log.info("未命中加固指纹，先做静态提取");
            extractApk(env, t.pkg, r.apkPath, sink, log, control);
            if (sink.isEmpty()) extractVdex(env, r.apkPath, sink, log, control);

            int classes = 0;
            for (DexCarver.Dex d : sink.items) classes += d.classes;
            long apkSize = new File(r.apkPath).length();
            boolean suspicious = pack != null && pack.score >= 25;
            boolean stubLike = !sink.isEmpty() && classes > 0 && classes < 200 && apkSize > 1024 * 1024;
            if (!sink.isEmpty() && !suspicious && !stubLike) return;
            if (sink.isEmpty()) {
                log.warn("静态提取为空，转入内存引擎");
            } else {
                log.warn("静态结果可疑（可见类 " + classes + " 个），继续内存扫描");
            }
        }

        stage(control, "launch", 0, 1);
        List<Integer> ids = ProcessUtil.launch(t.pkg, launchSettle(cfg, pack), plog);
        if (ids.isEmpty()) {
            extractApk(env, t.pkg, r.apkPath, sink, log, control);
            return;
        }
        r.pids = ids.size();
        int extraRounds = (pack != null && pack.antiDebug) ? 1 : 0;
        if (extraRounds > 0) log.warn("检测到反调试特征，追加捕获轮次");
        captureRounds(env, t.pkg, false, cfg, sink, r, log, extraRounds, control);

        boolean needDeep = sink.isEmpty()
                || (packed && pack != null && pack.sig != null && pack.sig.preferDeep)
                || (pack != null && pack.antiDebug && sink.items.size() < 2);
        if (needDeep) {
            if (sink.isEmpty()) log.warn("映射扫描为空，进入深度内存扫描");
            else log.info("该企业壳推荐深度扫描，补齐隐藏 DEX");
            captureRounds(env, t.pkg, true, cfg, sink, r, log, extraRounds, control);
        }
        if (sink.isEmpty() || (packed && sink.items.size() < 3)) {
            if (sink.isEmpty()) log.warn("深度扫描为空，扫描应用私有目录");
            else log.info("补充扫描私有目录，查找壳落盘的额外 DEX");
            extractFiles(env, t.pkg, sink, log, control);
        }
        if (sink.isEmpty()) {
            log.warn("私有目录无产出，尝试 VDEX / OAT");
            extractVdex(env, r.apkPath, sink, log, control);
        }
        if (sink.isEmpty()) {
            log.warn("VDEX 无产出，回退 APK 静态提取");
            extractApk(env, t.pkg, r.apkPath, sink, log, control);
        }
    }

    /**
     * Multi-round capture: freeze short, mirror regions, resume, wait, repeat.
     * Catches DEX that is decrypted late and survives shells that wipe memory or kill the
     * process when they detect debugging.
     */
    private static void captureRounds(DexEnv env, String pkg, boolean deep, DexConfig cfg,
                                      DexCarver.Sink sink, Result r, DexLog log,
                                      int extraRounds, DexControl control) {
        int baseRounds = cfg.strongMode ? cfg.safeRounds() : 2;
        baseRounds += extraRounds;
        int gap = cfg.safeGapMs();
        if (extraRounds > 0) {
            baseRounds = Math.max(baseRounds, 4);
            gap = Math.min(gap, 350);
            log.warn("反调试模式：短间隔脉冲捕获（" + baseRounds + " 轮 / " + gap + "ms）");
        }
        long deadline = System.currentTimeMillis()
                + (cfg.strongMode ? waitSecs(cfg, r.packer) * 1000L : 5000L);
        boolean relaunched = false;
        int round = 1;
        while (round <= 16) {
            checkCancel(control);
            List<Integer> ids = ProcessUtil.pids(pkg);
            if (ids.isEmpty()) {
                if (!relaunched) {
                    relaunched = true;
                    log.warn("目标进程已退出，重新启动一次以抢占解密窗口");
                    ProcessUtil.launch(pkg, 350, procLog(log));
                    round++;
                    continue;
                }
                log.warn("目标进程已退出（反调试 / ROOT 检测）· 可先用 Magisk DenyList 隐藏目标后重试");
                break;
            }
            r.pids = Math.max(r.pids, ids.size());
            stage(control, (deep ? "deep-scan" : "map-scan") + " r" + round, 0, ids.size());
            int before = sink.items.size();
            scanPids(env, ids, deep, cfg, sink, r, log, control);
            int added = sink.items.size() - before;
            log.info("捕获轮次 " + round + " · 新增 " + added + " · 累计 " + sink.items.size());
            boolean enough = round >= baseRounds && !sink.isEmpty();
            boolean timeout = System.currentTimeMillis() >= deadline;
            if (enough || timeout) break;
            round++;
            try { Thread.sleep(gap); } catch (InterruptedException ignored) {}
        }
        if (sink.isEmpty()) {
            log.warn("多轮捕获仍未取到 DEX · 检查 ROOT 隐藏 / 提高等待时间 / 改用深度扫描");
        }
    }

    private static void scanPids(DexEnv env, List<Integer> ids, boolean deep, DexConfig cfg,
                                 DexCarver.Sink sink, Result r, DexLog log, DexControl control) {
        if (ids == null || ids.isEmpty()) {
            log.err("目标进程不存在，无法扫描内存");
            return;
        }
        long maxBytes = cfg.safeMaxScanMb() * 1024L * 1024L;
        for (int pid : ids) {
            checkCancel(control);
            if (sink.items.size() >= 120) break;
            String maps = ProcessUtil.maps(pid);
            List<DumpEngine.Region> all = DumpEngine.parseMaps(maps);
            List<DumpEngine.Region> sel = DumpEngine.select(all, deep, maxBytes);
            r.regions += sel.size();
            log.info("pid " + pid + " · 内存段 " + all.size() + " · 候选 " + sel.size()
                    + " · 上限 " + (maxBytes / 1048576) + "MB" + (deep ? " · DEEP" : ""));
            if (sel.isEmpty()) continue;

            FreezeGuard.mark(env, pid);
            if (!ProcessUtil.freeze(pid)) {
                log.warn("pid " + pid + " 未能确认进入冻结态，内存镜像可能不一致");
            }
            try {
                long total = 0;
                int okCount = 0;
                File cache = new File(env.cacheDir(), "dexforge-segments");
                cache.mkdirs();
                for (int i = 0; i < sel.size(); i++) {
                    checkCancel(control);
                    stage(control, (deep ? "deep-scan" : "map-scan") + " pid" + pid, i, sel.size());
                    if (total > maxBytes) {
                        log.warn("达到扫描上限 " + (maxBytes / 1048576) + "MB，停止");
                        break;
                    }
                    DumpEngine.Region rg = sel.get(i);
                    File raw = new File(cache, "seg_" + pid + "_" + i + ".bin");
                    boolean ok = DumpEngine.dumpRegion(pid, rg, raw);
                    if (ok) {
                        okCount++;
                        total += raw.length();
                        DexCarver.carve(raw, rg.name(), sink, carver(log));
                    }
                    if (cfg.keepTemp) {
                        raw.renameTo(new File(sink.outDir, "raw_" + pid + "_" + i + ".bin"));
                    } else {
                        raw.delete();
                    }
                    if ((i + 1) % 12 == 0) {
                        log.info("进度 " + (i + 1) + "/" + sel.size() + " 段 · "
                                + (total / 1048576) + "MB · 已取 " + sink.items.size() + " DEX");
                    }
                }
                r.scannedBytes += total;
                if (okCount == 0 && !sel.isEmpty()) {
                    log.warn("无法读取 /proc/" + pid + "/mem · 请确认 su 拥有 ptrace 权限且 SELinux 放行");
                }
            } finally {
                ProcessUtil.thaw(pid);
                FreezeGuard.clear(env, pid);
            }
        }
    }

    private static void extractApk(DexEnv env, String pkg, String apkPath, DexCarver.Sink sink,
                                   DexLog log, DexControl control) {
        List<String> paths = Shell.pmPaths(pkg);
        if (paths.isEmpty() && apkPath != null && apkPath.length() > 0) paths.add(apkPath);
        if (paths.isEmpty()) {
            log.warn("APK 路径不可用，跳过静态提取");
            return;
        }
        int idx = 0;
        for (String path : paths) {
            stage(control, "apk", idx, paths.size());
            File apk = readableApk(env, path);
            if (apk == null) continue;
            ZipFile zip = null;
            try {
                zip = new ZipFile(apk);
                java.util.Enumeration<? extends ZipEntry> en = zip.entries();
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    String name = e.getName();
                    String lower = name.toLowerCase(Locale.US);
                    boolean isDex = lower.matches("classes[0-9]*\\.dex")
                            || (lower.startsWith("assets/") && lower.endsWith(".dex"));
                    if (!isDex) continue;
                    long size = e.getSize();
                    if (size <= 0 || size > 96L * 1024 * 1024) continue;
                    File tmp = new File(env.cacheDir(), "dexforge_apk_entry_" + (idx++) + ".dex");
                    if (!copyEntry(zip, e, tmp, size)) continue;
                    DexCarver.carve(tmp, "APK:" + new File(name).getName(), sink, carver(log));
                    tmp.delete();
                }
                log.info("静态提取  " + new File(path).getName());
            } catch (Throwable ex) {
                log.warn("解包失败 " + new File(path).getName() + ": " + ex.getMessage());
            } finally {
                if (zip != null) try { zip.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static boolean copyEntry(ZipFile zip, ZipEntry e, File out, long size) {
        InputStream in = null;
        FileOutputStream fos = null;
        try {
            in = zip.getInputStream(e);
            fos = new FileOutputStream(out);
            byte[] buf = new byte[65536];
            long total = 0;
            int n;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > size + 1024) break;
                fos.write(buf, 0, n);
            }
            fos.flush();
            return total > 0;
        } catch (Throwable t) {
            return false;
        } finally {
            if (in != null) try { in.close(); } catch (Throwable ignored) {}
            if (fos != null) try { fos.close(); } catch (Throwable ignored) {}
        }
    }

    private static void extractFiles(DexEnv env, String pkg, DexCarver.Sink sink,
                                     DexLog log, DexControl control) {
        String[] roots = {"/data/data/" + pkg, "/data/user/0/" + pkg, "/data/user_de/0/" + pkg};
        StringBuilder cmd = new StringBuilder("find ");
        for (String root : roots) cmd.append(RootShell.quote(root)).append(' ');
        cmd.append("-type f \\( -name '*.dex' -o -name '*.vdex' -o -name '*.odex' \\) -size +4k 2>/dev/null | head -n 40");
        RootShell.Result rr = RootShell.exec(cmd.toString(), 60);
        if (rr.out == null || rr.out.trim().length() == 0) {
            log.info("私有目录没有 dex/vdex 文件");
            return;
        }
        String[] paths = rr.out.trim().split("\n");
        File cache = new File(env.cacheDir(), "dexforge-files");
        cache.mkdirs();
        int n = 0;
        for (String path : paths) {
            checkCancel(control);
            stage(control, "files", n, paths.length);
            path = path.trim();
            if (path.length() == 0) continue;
            File tmp = new File(cache, "file_" + (n++) + ".bin");
            RootShell.exec("dd if=" + RootShell.quote(path) + " of=" + RootShell.quote(tmp.getAbsolutePath())
                    + " bs=65536 2>/dev/null; chmod 644 " + RootShell.quote(tmp.getAbsolutePath()), 180);
            if (tmp.exists() && tmp.length() > 0) {
                log.info("文件  " + path + "  " + (tmp.length() / 1024) + " KB");
                DexCarver.carve(tmp, "FILE:" + new File(path).getName(), sink, carver(log));
            }
            tmp.delete();
            if (sink.items.size() >= 120) break;
        }
        log.info("私有目录扫描完成 · " + n + " 个文件");
    }

    private static void extractVdex(DexEnv env, String apkPath, DexCarver.Sink sink, DexLog log,
                                   DexControl control) {
        if (apkPath == null || !apkPath.startsWith("/data/app/")) {
            log.warn("未找到应用安装目录，跳过 VDEX");
            return;
        }
        File apk = new File(apkPath);
        String dir = apk.getParent();
        if (dir == null) return;
        String[] abis = {"arm64", "arm", "x86_64", "x86"};
        String[] exts = {"vdex", "odex"};
        int i = 0;
        boolean found = false;
        for (String abi : abis) {
            for (String ext : exts) {
                stage(control, "vdex", i, abis.length * exts.length);
                String path = dir + "/oat/" + abi + "/base." + ext;
                RootShell.Result ex = RootShell.exec("[ -f " + RootShell.quote(path) + " ] && echo YES", 10);
                if (ex.out == null || !ex.out.contains("YES")) continue;
                found = true;
                String sz = RootShell.exec("stat -c %s " + RootShell.quote(path) + " 2>/dev/null", 10).out;
                long size = 0;
                try { size = Long.parseLong(sz.trim()); } catch (Throwable ignored) {}
                if (size > 768L * 1024 * 1024) {
                    log.warn("跳过过大的 " + ext + " (" + (size / 1048576) + "MB)");
                    continue;
                }
                File tmp = new File(env.cacheDir(), "dexforge_vdex_" + (i++) + "." + ext);
                log.info("复制 " + abi + "/base." + ext + " · " + (size / 1048576) + "MB");
                RootShell.exec("dd if=" + RootShell.quote(path) + " of=" + RootShell.quote(tmp.getAbsolutePath())
                        + " bs=65536 2>/dev/null; chmod 644 " + RootShell.quote(tmp.getAbsolutePath()), 300);
                if (tmp.exists() && tmp.length() > 0) {
                    DexCarver.carve(tmp, "VDEX:" + abi + "/base." + ext, sink, carver(log));
                }
                tmp.delete();
            }
        }
        if (!found) log.warn("未找到 base.vdex（应用可能从未编译过）");
    }

    private static void dumpLibs(DexEnv env, DexTarget t, DexConfig cfg, Result r,
                                 DexLog log, ProcessUtil.Log plog, DexControl control) {
        List<Integer> ids = ProcessUtil.ensureRunning(t.pkg, Math.min(8, waitSecs(cfg, r.packer)), plog);
        if (ids.isEmpty()) return;
        File soDir = new File(r.outDir, "so");
        soDir.mkdirs();
        Set<String> seen = new HashSet<String>();
        int count = 0;
        for (int pid : ids) {
            checkCancel(control);
            List<DumpEngine.Region> all = DumpEngine.parseMaps(ProcessUtil.maps(pid));
            for (DumpEngine.Region rg : all) {
                checkCancel(control);
                String path = rg.path;
                if (path == null || !path.endsWith(".so") || !path.startsWith("/data/")) continue;
                if (seen.contains(path)) continue;
                seen.add(path);
                stage(control, "so-dump", count, all.size());
                String base = new File(path).getName();
                File dst = new File(soDir, base + "_" + Integer.toHexString(path.hashCode()));
                RootShell.exec("cp " + RootShell.quote(path) + " " + RootShell.quote(dst.getAbsolutePath())
                        + " 2>/dev/null; chmod 644 " + RootShell.quote(dst.getAbsolutePath()), 60);
                if (dst.exists() && dst.length() > 0) {
                    r.libs.add(dst.getAbsolutePath());
                    count++;
                    log.ok("SO  " + base + "  " + (dst.length() / 1024) + " KB");
                }
            }
        }
        log.info("共转储 " + count + " 个 native 库 → " + soDir.getAbsolutePath());
    }

    private static void frida(DexEnv env, DexTarget t, DexConfig cfg, DexCarver.Sink sink, Result r,
                              DexLog log, ProcessUtil.Log plog, DexControl control) {
        FridaEngine.Env fenv = FridaEngine.detect();
        log.info("Frida 环境  " + fenv.summary());
        String asset;
        if (cfg.fridaScript != null && cfg.fridaScript.length() > 0) {
            asset = cfg.fridaScript;
        } else if (r.packer != null && r.packer.script != null && r.packer.script.length() > 0) {
            asset = r.packer.script;
        } else {
            asset = "01_universal_dexdump.js";
        }
        log.info("选用脚本  " + asset);
        String js = FridaEngine.readAsset(env, asset);
        if (js.length() == 0) {
            log.err("内置脚本读取失败");
        } else {
            File local = FridaEngine.writeScript(env, asset, js);
            String remote = local == null ? "" : FridaEngine.pushScript(local, "dexforge_" + System.currentTimeMillis() + ".js");
            if (remote.length() > 0) log.info("脚本已推送  " + remote);

            if (fenv.usable() && remote.length() > 0) {
                if (FridaEngine.ensureServer(fenv)) {
                    checkCancel(control);
                    stage(control, "frida-inject", 0, 1);
                    log.info("frida-server 就绪，开始注入（最长 120s）…");
                    List<Integer> ids = ProcessUtil.pids(t.pkg);
                    int pid = ids.isEmpty() ? 0 : ids.get(0);
                    String out = FridaEngine.inject(t.pkg, pid, remote, fenv, 120);
                    stage(control, "frida-inject", 1, 1);
                    checkCancel(control);
                    if (out != null && out.length() > 0) {
                        String[] lines = out.split("\n");
                        int shown = 0;
                        for (String line : lines) {
                            if (line.trim().length() == 0) continue;
                            log.raw("F  " + DexText.ellipsize(line, 220));
                            if (++shown >= 24) { log.info("…"); break; }
                        }
                    }
                } else {
                    log.warn("frida-server 启动失败（检查 su 权限 / 架构）");
                }
            } else {
                log.warn("未检测到可用的 frida-server / CLI");
            }
        }

        log.info("启动内存兜底引擎，确保本次仍有 DEX 产出");
        List<Integer> ids = ProcessUtil.launch(t.pkg, cfg.strongMode ? 300 : 0, plog);
        if (!ids.isEmpty()) {
            r.pids = ids.size();
            int extra = (r.packer != null && r.packer.antiDebug) ? 1 : 0;
            captureRounds(env, t.pkg, false, cfg, sink, r, log, extra, control);
            if (sink.isEmpty()) captureRounds(env, t.pkg, true, cfg, sink, r, log, extra, control);
        }
        if (sink.isEmpty()) extractVdex(env, r.apkPath, sink, log, control);
    }

    /* ------------------------------------------------------------------ */
    /* output                                                              */
    /* ------------------------------------------------------------------ */

    private static void finalizeDexes(DexCarver.Sink sink) {
        Collections.sort(sink.items, new Comparator<DexCarver.Dex>() {
            @Override public int compare(DexCarver.Dex a, DexCarver.Dex b) {
                if (a.size != b.size) return b.size > a.size ? 1 : -1;
                return b.classes - a.classes;
            }
        });
        for (int i = 0; i < sink.items.size(); i++) {
            DexCarver.Dex d = sink.items.get(i);
            File target = new File(sink.outDir, String.format(Locale.US, "classes_%02d.dex", i + 1));
            if (d.file != null && d.file.exists()) {
                if (target.exists()) target.delete();
                if (!d.file.renameTo(target)) {
                    try {
                        copyFile(d.file, target);
                        d.file.delete();
                    } catch (Throwable ignored) {}
                }
                d.file = target;
            }
        }
    }

    private static void writeReport(Result r, String stamp) {
        StringBuilder b = new StringBuilder();
        b.append("DEXFORGE / UNPACK REPORT\n");
        b.append("========================\n");
        b.append("time      : ").append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date())).append('\n');
        b.append("package   : ").append(r.pkg).append('\n');
        b.append("label     : ").append(r.label).append('\n');
        b.append("engine    : ").append(r.engine).append('\n');
        b.append("packer    : ").append(r.packer == null ? "unknown" : r.packer.summary()).append('\n');
        b.append("apk       : ").append(r.apkPath).append('\n');
        b.append("pids      : ").append(r.pids).append('\n');
        b.append("regions   : ").append(r.regions).append('\n');
        b.append("scanned   : ").append(r.scannedBytes / 1048576).append(" MB\n");
        b.append("duration  : ").append(r.prettyDuration()).append('\n');
        b.append("cdex      : ").append(r.cdex).append(" (CompactDex skipped)\n");
        b.append("dex count : ").append(r.dexes.size()).append('\n');
        b.append("dex bytes : ").append(r.prettyTotal()).append("\n\n");
        int i = 1;
        for (DexCarver.Dex d : r.dexes) {
            b.append(String.format(Locale.US, "[%02d] %s\n", i++, d.file == null ? "?" : d.file.getName()));
            b.append("     size    : ").append(d.size).append(" bytes\n");
            b.append("     classes : ").append(d.classes).append('\n');
            b.append("     version : ").append(d.version).append('\n');
            b.append("     sha256  : ").append(d.sha256).append('\n');
            b.append("     source  : ").append(d.source).append('\n');
        }
        if (!r.libs.isEmpty()) {
            b.append("\nnative libs:\n");
            for (String s : r.libs) b.append("  ").append(s).append('\n');
        }
        try {
            FileOutputStream fos = new FileOutputStream(new File(r.outDir, "report.txt"));
            fos.write(b.toString().getBytes("UTF-8"));
            fos.close();
        } catch (Throwable ignored) {}
    }

    /**
     * Optional export through root. With an empty {@link DexConfig#outDir} nothing is copied
     * out of the app sandbox — the MCP client reads the paths from the job result instead.
     */
    private static void export(Result r, DexConfig cfg, String stamp) {
        if (!cfg.autoExport || cfg.outDir == null || cfg.outDir.trim().length() == 0) {
            r.destDir = r.outDir;
            return;
        }
        String dest = cfg.outDir.trim().replaceAll("/+$", "") + "/" + safeDir(r.pkg) + "/" + stamp;
        StringBuilder cmd = new StringBuilder();
        cmd.append("mkdir -p ").append(RootShell.quote(dest)).append("; ");
        cmd.append("cp ").append(RootShell.quote(r.outDir)).append("/*.dex ")
                .append(RootShell.quote(dest)).append("/ 2>/dev/null; ");
        cmd.append("cp ").append(RootShell.quote(r.outDir)).append("/report.txt ")
                .append(RootShell.quote(dest)).append("/ 2>/dev/null; ");
        if (!r.libs.isEmpty()) {
            cmd.append("mkdir -p ").append(RootShell.quote(dest)).append("/so; ");
            cmd.append("cp ").append(RootShell.quote(r.outDir)).append("/so/* ")
                    .append(RootShell.quote(dest)).append("/so/ 2>/dev/null; ");
            cmd.append("chmod 755 ").append(RootShell.quote(dest)).append("/so 2>/dev/null; ");
            cmd.append("chmod 644 ").append(RootShell.quote(dest)).append("/so/* 2>/dev/null; ");
        }
        cmd.append("chmod 755 ").append(RootShell.quote(dest)).append(" 2>/dev/null; ");
        cmd.append("chmod 644 ").append(RootShell.quote(dest)).append("/*.dex ")
                .append(RootShell.quote(dest)).append("/report.txt 2>/dev/null; ");
        cmd.append("ls ").append(RootShell.quote(dest)).append(" 2>/dev/null");
        RootShell.Result rr = RootShell.exec(cmd.toString(), 120);
        if (rr.out != null && rr.out.contains(".dex")) {
            r.destDir = dest;
            r.exported = true;
        } else {
            r.destDir = r.outDir;
        }
    }

    /* ------------------------------------------------------------------ */
    /* helpers                                                             */
    /* ------------------------------------------------------------------ */

    private static File readableApk(DexEnv env, String path) {
        File f = new File(path);
        if (f.canRead() && f.length() > 0) return f;
        File out = new File(env.cacheDir(), "dexforge_src_" + Math.abs(path.hashCode()) + ".apk");
        if (out.exists() && out.length() > 0) return out;
        RootShell.exec("cat " + RootShell.quote(path) + " > " + RootShell.quote(out.getAbsolutePath())
                + " && chmod 644 " + RootShell.quote(out.getAbsolutePath()), 240);
        return out.exists() && out.length() > 0 ? out : null;
    }

    private static void copyFile(File src, File dst) throws Exception {
        InputStream in = new java.io.FileInputStream(src);
        FileOutputStream out = new FileOutputStream(dst);
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        in.close();
        out.close();
    }

    private static String safeDir(String pkg) {
        return pkg.replaceAll("[^a-zA-Z0-9._-]", "_");
    }
}
