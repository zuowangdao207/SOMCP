package com.soreverse.mcp.dexforge;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/** Non-root shell helpers (pm, am, processes). */
public final class Shell {

    public static class Result {
        public int code = -1;
        public String out = "";
        public boolean aborted = false;
    }

    private Shell() {}

    public static Result sh(String cmd, int timeoutSec) {
        Result r = new Result();
        Process p;
        try {
            p = new ProcessBuilder("sh", "-c", cmd).redirectErrorStream(true).start();
        } catch (Throwable e) {
            r.out = e.getMessage();
            return r;
        }
        final InputStream in = p.getInputStream();
        final ByteArrayOutputStream bos = new ByteArrayOutputStream();
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                byte[] b = new byte[4096];
                int n;
                try { while ((n = in.read(b)) > 0) bos.write(b, 0, n); } catch (Throwable ignored) {}
            }
        });
        t.setDaemon(true);
        t.start();
        long deadline = System.currentTimeMillis() + timeoutSec * 1000L;
        while (true) {
            try { r.code = p.exitValue(); break; }
            catch (IllegalThreadStateException e) {
                if (System.currentTimeMillis() > deadline) {
                    kill(p);
                    break;
                }
                try {
                    Thread.sleep(40);
                } catch (InterruptedException ie) {
                    r.aborted = true;
                    kill(p);
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        try { t.join(1000); } catch (Throwable ignored) {}
        r.out = utf8(bos).trim();
        return r;
    }

    private static String utf8(ByteArrayOutputStream bos) {
        try { return bos.toString("UTF-8"); } catch (Throwable t) { return bos.toString(); }
    }

    /** SIGTERM then SIGKILL: `su` / `sh` wrappers often ignore the polite signal. */
    private static void kill(Process p) {
        try { p.destroy(); } catch (Throwable ignored) {}
        try { p.destroyForcibly(); } catch (Throwable ignored) {}
    }

    /** Returns the base APK path or empty string. */
    public static String pmPath(String pkg) {
        if (!DexText.isPackage(pkg)) return "";
        String p = firstPath(sh("pm path " + RootShell.quote(pkg), 15).out);
        if (p.length() > 0) return p;
        // package visibility may hide it; root shell always sees all packages
        return firstPath(RootShell.exec("pm path " + RootShell.quote(pkg), 15).out);
    }

    private static String firstPath(String out) {
        if (out == null) return "";
        for (String s : out.split("\n")) {
            s = s.trim();
            if (s.startsWith("package:")) return s.substring(8).trim();
        }
        return "";
    }

    /** All APK paths via pm without prompting for root (splits included). */
    public static java.util.List<String> pmPathsNoRoot(String pkg) {
        java.util.List<String> list = new java.util.ArrayList<String>();
        collectPaths(sh(pkg == null ? "pm path" : "pm path " + RootShell.quote(pkg), 15).out, list);
        return list;
    }

    /** All APK paths (base + splits). */
    public static java.util.List<String> pmPaths(String pkg) {
        java.util.List<String> list = new java.util.ArrayList<String>();
        if (!DexText.isPackage(pkg)) return list;
        Result r = sh("pm path " + RootShell.quote(pkg), 15);
        collectPaths(r.out, list);
        if (list.isEmpty()) {
            collectPaths(RootShell.exec("pm path " + RootShell.quote(pkg), 15).out, list);
        }
        return list;
    }

    private static void collectPaths(String out, java.util.List<String> list) {
        if (out == null) return;
        for (String s : out.split("\n")) {
            s = s.trim();
            if (s.startsWith("package:")) {
                String p = s.substring(8).trim();
                if (p.length() > 0 && !list.contains(p)) list.add(p);
            }
        }
    }

    /** Resolves the launcher component, e.g. com.foo/.MainActivity. */
    public static String launcherComponent(String pkg) {
        if (!DexText.isPackage(pkg)) return "";
        Result r = sh("cmd package resolve-activity --brief " + RootShell.quote(pkg), 15);
        if (r.out == null) return "";
        String[] parts = r.out.split("\n");
        for (int i = parts.length - 1; i >= 0; i--) {
            String s = parts[i].trim();
            if (s.contains("/") && !s.contains(" ")) return s;
        }
        return "";
    }
}
