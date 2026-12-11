package com.soreverse.mcp.dexforge;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/** Thin wrapper around a root shell (su -c). */
public final class RootShell {

    public static class Result {
        public int code = -1;
        public String out = "";
        public boolean timeout = false;
        /** True when the calling thread was interrupted and the child was killed. */
        public boolean aborted = false;

        public boolean ok() { return code == 0; }

        public boolean has(String needle) {
            return out != null && out.contains(needle);
        }
    }

    private RootShell() {}

    public static Result exec(String cmd) {
        return exec(cmd, 90);
    }

    public static Result exec(String cmd, int timeoutSec) {
        Result r = new Result();
        Process p;
        try {
            p = new ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start();
        } catch (Throwable e) {
            r.out = "无法启动 su: " + e.getMessage();
            return r;
        }
        final InputStream in = p.getInputStream();
        final ByteArrayOutputStream bos = new ByteArrayOutputStream();
        Thread reader = new Thread(new Runnable() {
            @Override public void run() {
                byte[] b = new byte[8192];
                int n;
                try {
                    while ((n = in.read(b)) > 0) bos.write(b, 0, n);
                } catch (Throwable ignored) {}
            }
        });
        reader.setDaemon(true);
        reader.start();

        long deadline = System.currentTimeMillis() + timeoutSec * 1000L;
        while (true) {
            try {
                r.code = p.exitValue();
                break;
            } catch (IllegalThreadStateException e) {
                if (System.currentTimeMillis() > deadline) {
                    r.timeout = true;
                    kill(p);
                    break;
                }
                try {
                    Thread.sleep(40);
                } catch (InterruptedException ie) {
                    // A cancelled job must not leave a 180s `dd` running in the background:
                    // kill the child and keep the interrupt flag for the next check.
                    r.aborted = true;
                    kill(p);
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        try { reader.join(1500); } catch (Throwable ignored) {}
        try { r.out = bos.toString("UTF-8").trim(); } catch (Throwable t) { r.out = bos.toString().trim(); }
        return r;
    }

    /** SIGTERM then SIGKILL: `su` often ignores the polite signal and keeps the child alive. */
    private static void kill(Process p) {
        try { p.destroy(); } catch (Throwable ignored) {}
        try { p.destroyForcibly(); } catch (Throwable ignored) {}
    }

    public static boolean isRoot() {
        Result r = exec("id", 25);
        return r.out != null && r.out.contains("uid=0");
    }

    public static String quote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }
}
