package com.soreverse.mcp.dexforge;

import java.util.ArrayList;
import java.util.List;

/** Process discovery and launch helpers (root shell based). */
public final class ProcessUtil {

    public interface Log { void line(String s); }

    private ProcessUtil() {}

    public static List<Integer> pids(String pkg) {
        List<Integer> ids = new ArrayList<Integer>();
        if (!DexText.isPackage(pkg)) return ids;
        RootShell.Result r = RootShell.exec("ps -A -o PID,NAME 2>/dev/null", 20);
        if (r.out != null) {
            String[] lines = r.out.split("\n");
            for (String line : lines) {
                line = line.trim();
                if (line.length() == 0) continue;
                String[] p = line.split("\\s+");
                if (p.length < 2) continue;
                int pid;
                try { pid = Integer.parseInt(p[0]); } catch (Throwable t) { continue; }
                String name = p[1];
                // `ps -o NAME` prints comm, which the kernel truncates to 15 characters: a long
                // package name shows up cut off, so accept the truncated prefix as well.
                boolean truncated = name.length() >= 15 && pkg.startsWith(name);
                if (name.equals(pkg) || name.startsWith(pkg + ":") || truncated) {
                    if (!ids.contains(pid)) ids.add(pid);
                }
            }
        }
        if (ids.isEmpty()) {
            RootShell.Result pr = RootShell.exec("pidof " + RootShell.quote(pkg), 10);
            if (pr.out != null) {
                String[] parts = pr.out.trim().split("\\s+");
                for (String s : parts) {
                    try {
                        int pid = Integer.parseInt(s.trim());
                        if (!ids.contains(pid)) ids.add(pid);
                    } catch (Throwable ignored) {}
                }
            }
        }
        return ids;
    }

    public static String maps(int pid) {
        RootShell.Result r = RootShell.exec("cat /proc/" + pid + "/maps 2>/dev/null", 25);
        return r.out == null ? "" : r.out;
    }

    /**
     * SIGSTOP the target and confirm it really stopped.
     *
     * @return false only when /proc/<pid>/stat was readable and the process is not in state T;
     *         an unreadable stat (no root, process already gone) is treated as "unknown" so the
     *         pipeline keeps going instead of aborting on a device quirk.
     */
    public static boolean freeze(int pid) {
        RootShell.exec("kill -STOP " + pid, 10);
        RootShell.Result st = RootShell.exec("cat /proc/" + pid + "/stat 2>/dev/null", 10);
        String out = st.out == null ? "" : st.out;
        int close = out.lastIndexOf(')');
        if (close < 0 || close + 2 >= out.length()) return true;
        char state = out.charAt(close + 2);
        return state == 'T' || state == 't';
    }

    /**
     * Resume the target. A pending interrupt is cleared first: the pipeline calls this from a
     * finally block after cancellation, and an aborted `kill -CONT` would leave the app frozen.
     */
    public static void thaw(int pid) {
        boolean interrupted = Thread.interrupted();
        RootShell.exec("kill -CONT " + pid, 10);
        if (interrupted) Thread.currentThread().interrupt();
    }

    /** Launch (or attach to) the target and return after a short settle. */
    public static List<Integer> launch(String pkg, int settleMs, Log log) {
        if (!DexText.isPackage(pkg)) {
            log.line("-- 非法包名，已拒绝启动");
            return new ArrayList<Integer>();
        }
        List<Integer> ids = pids(pkg);
        if (!ids.isEmpty()) {
            log.line("·· 目标已在运行 · pid " + ids.get(0));
            if (settleMs > 0) sleep(settleMs);
            return pids(pkg);
        }

        log.line("·· 启动目标应用…");
        RootShell.exec("am force-stop " + RootShell.quote(pkg), 25);
        String comp = Shell.launcherComponent(pkg);
        if (comp.length() > 0) {
            RootShell.exec("am start -n " + RootShell.quote(comp), 20);
        } else {
            RootShell.exec("monkey -p " + RootShell.quote(pkg) + " -c android.intent.category.LAUNCHER 1", 30);
        }

        ids = waitPid(pkg, 12000);
        if (ids.isEmpty() && comp.length() > 0) {
            log.line("·· 使用 monkey 重试");
            RootShell.exec("monkey -p " + RootShell.quote(pkg) + " -c android.intent.category.LAUNCHER 1", 30);
            ids = waitPid(pkg, 12000);
        }
        if (ids.isEmpty()) {
            log.line("-- 应用未能启动（可能已停止或需要解锁屏幕）");
            return ids;
        }
        log.line("++ 已启动 · pid " + ids.get(0));
        if (settleMs > 0) sleep(settleMs);
        return pids(pkg);
    }

    public static List<Integer> ensureRunning(String pkg, int waitSeconds, Log log) {
        if (!DexText.isPackage(pkg)) {
            log.line("-- 非法包名，已拒绝启动");
            return new ArrayList<Integer>();
        }
        List<Integer> ids = pids(pkg);
        if (!ids.isEmpty()) {
            log.line("·· 目标已在运行 · pid " + ids.get(0));
            settle(ids.get(0), waitSeconds, log);
            return pids(pkg);
        }
        ids = launch(pkg, 0, log);
        if (!ids.isEmpty()) settle(ids.get(0), waitSeconds, log);
        return pids(pkg);
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException ie) {
            // keep the flag: the next shell call aborts immediately instead of waiting it out
            Thread.currentThread().interrupt();
        }
    }

    private static List<Integer> waitPid(String pkg, int timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        List<Integer> ids = new ArrayList<Integer>();
        while (System.currentTimeMillis() < deadline) {
            ids = pids(pkg);
            if (!ids.isEmpty()) return ids;
            try {
                Thread.sleep(150);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return ids;
            }
        }
        return ids;
    }

    /** Give the packer time to decrypt; stop early once real DEX segments show up. */
    private static void settle(int pid, int waitSeconds, Log log) {
        int max = Math.max(4, waitSeconds);
        int waited = 0;
        while (waited < max) {
            try {
                Thread.sleep(1000);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            }
            waited++;
            if (waited % 2 == 0) {
                int n = DumpEngine.countDexLike(DumpEngine.parseMaps(maps(pid)));
                if (waited >= 8 && n >= 3) {
                    log.line("·· 已出现 " + n + " 个 DEX 内存段，提前开始");
                    break;
                }
            }
        }
        log.line("·· 加载等待 " + waited + "s");
    }
}
