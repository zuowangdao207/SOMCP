package com.soreverse.mcp.dexforge;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
/**

 * Crash guard for the freeze window.
 *
 * The pipeline SIGSTOPs the target while it mirrors memory. If the app is killed, the job is
 * cancelled mid-command, or the device reboots the app process, nothing would ever send
 * SIGCONT and the target app stays frozen forever. Every freeze is therefore recorded on disk
 * and the record is cleared on thaw; {@link #resumeAll} replays the missing SIGCONTs.
 */
public final class FreezeGuard {

    private static final String FILE = "frozen_pids";

    private FreezeGuard() {}

    public static synchronized void mark(DexEnv env, int pid) {
        List<Integer> pids = read(env);
        if (pids.contains(pid)) return;
        pids.add(pid);
        write(env, pids);
    }

    public static synchronized void clear(DexEnv env, int pid) {
        List<Integer> pids = read(env);
        if (!pids.remove(Integer.valueOf(pid))) return;
        write(env, pids);
    }

    /**
     * Sends SIGCONT to every recorded pid and clears the record.
     *
     * @return how many pids were resumed (a pid that already exited simply fails the kill).
     */
    public static synchronized int resumeAll(DexEnv env) {
        List<Integer> pids = read(env);
        if (pids.isEmpty()) return 0;
        // Without root the SIGCONTs would silently fail — keep the record so a later run with
        // root granted can still rescue the frozen process.
        if (!RootShell.isRoot()) return 0;
        StringBuilder cmd = new StringBuilder();
        for (int pid : pids) {
            if (cmd.length() > 0) cmd.append("; ");
            cmd.append("kill -CONT ").append(pid).append(" 2>/dev/null");
        }
        RootShell.exec(cmd.toString(), 20);
        write(env, new ArrayList<Integer>());
        return pids.size();
    }

    private static File file(DexEnv env) {
        return new File(env.filesDir(), FILE);
    }

    static List<Integer> read(DexEnv env) {
        List<Integer> out = new ArrayList<Integer>();
        File f = file(env);
        if (!f.isFile()) return out;
        InputStream in = null;
        try {
            in = new FileInputStream(f);
            BufferedReader r = new BufferedReader(new InputStreamReader(in, "UTF-8"));
            String line;
            while ((line = r.readLine()) != null) {
                for (String s : line.split("[,\\s]+")) {
                    if (s.length() == 0) continue;
                    try { out.add(Integer.parseInt(s)); } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {
            // empty or truncated record: nothing to resume
        } finally {
            if (in != null) try { in.close(); } catch (Throwable ignored) {}
        }
        return out;
    }

    private static void write(DexEnv env, List<Integer> pids) {
        StringBuilder b = new StringBuilder();
        for (int pid : pids) {
            if (b.length() > 0) b.append(',');
            b.append(pid);
        }
        File f = file(env);
        try {
            f.getParentFile().mkdirs();
            FileOutputStream fos = new FileOutputStream(f);
            try { fos.write(b.toString().getBytes("UTF-8")); } finally { fos.close(); }
        } catch (Throwable ignored) {}
    }
}
