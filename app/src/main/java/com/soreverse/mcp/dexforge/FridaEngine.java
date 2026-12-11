package com.soreverse.mcp.dexforge;


import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

/** Detects and drives an on-device frida-server / frida CLI, if present. */
public final class FridaEngine {

    public static class Env {
        public String serverPath = "";
        public String cliPath = "";
        public String injectPath = "";
        public boolean running;
        public String version = "";

        public boolean hasServer() { return serverPath.length() > 0; }
        public boolean hasCli() { return cliPath.length() > 0; }
        public boolean hasInject() { return injectPath.length() > 0; }
        public boolean usable() { return hasServer() && (hasCli() || hasInject()); }

        public String summary() {
            if (!hasServer() && !hasCli()) return "未安装 Frida 环境";
            StringBuilder b = new StringBuilder();
            b.append(hasServer() ? "server ✓" : "server ✗");
            b.append(" · ");
            b.append(hasCli() ? "cli ✓" : (hasInject() ? "inject ✓" : "cli ✗"));
            if (running) b.append(" · 运行中");
            return b.toString();
        }
    }

    private static final String[] SERVER_CANDIDATES = {
            "/data/local/tmp/frida-server",
            "/data/local/tmp/re.frida.server",
            "/data/adb/modules/frida-server/system/bin/frida-server",
            "/data/data/com.termux/files/usr/bin/frida-server"
    };

    private static final String[] CLI_CANDIDATES = {
            "/data/local/tmp/frida",
            "/data/data/com.termux/files/usr/bin/frida",
            "/system/bin/frida"
    };

    private static final String[] INJECT_CANDIDATES = {
            "/data/local/tmp/frida-inject",
            "/data/data/com.termux/files/usr/bin/frida-inject"
    };

    private FridaEngine() {}

    public static Env detect() {
        Env e = new Env();
        e.serverPath = firstExecutable(SERVER_CANDIDATES);
        e.cliPath = firstExecutable(CLI_CANDIDATES);
        e.injectPath = firstExecutable(INJECT_CANDIDATES);
        RootShell.Result ps = RootShell.exec("ps -A -o NAME 2>/dev/null | grep -i frida | grep -v grep", 15);
        e.running = ps.out != null && ps.out.toLowerCase().contains("frida");
        if (e.hasCli()) {
            RootShell.Result v = RootShell.exec(RootShell.quote(e.cliPath) + " --version 2>/dev/null", 20);
            if (v.out != null) e.version = v.out.trim();
        }
        return e;
    }

    private static String firstExecutable(String[] paths) {
        for (String p : paths) {
            RootShell.Result r = RootShell.exec("[ -x " + RootShell.quote(p) + " ] && echo YES", 8);
            if (r.out != null && r.out.contains("YES")) return p;
        }
        return "";
    }

    public static boolean ensureServer(Env e) {
        if (!e.hasServer()) return false;
        if (e.running) return true;
        String cmd = "nohup " + RootShell.quote(e.serverPath) + " -D >/dev/null 2>&1 &";
        RootShell.exec(cmd, 15);
        for (int i = 0; i < 8; i++) {
            try { Thread.sleep(500); } catch (InterruptedException ignored) {}
            RootShell.Result ps = RootShell.exec("ps -A -o NAME 2>/dev/null | grep -i frida | grep -v grep", 10);
            if (ps.out != null && ps.out.toLowerCase().contains("frida")) {
                e.running = true;
                return true;
            }
        }
        return false;
    }

    public static File writeScript(DexEnv env, String assetName, String content) {
        File dir = new File(env.cacheDir(), "frida");
        dir.mkdirs();
        File f = new File(dir, assetName);
        try {
            FileOutputStream fos = new FileOutputStream(f);
            fos.write(content.getBytes("UTF-8"));
            fos.close();
            return f;
        } catch (Throwable t) {
            return null;
        }
    }

    public static String pushScript(File local, String remoteName) {
        String remote = "/data/local/tmp/" + remoteName;
        RootShell.Result r = RootShell.exec("cp " + RootShell.quote(local.getAbsolutePath()) + " "
                + RootShell.quote(remote) + " && chmod 644 " + RootShell.quote(remote) + " && echo OK", 20);
        if (r.out != null && r.out.contains("OK")) return remote;
        return "";
    }

    /** Injects via frida CLI (spawn) or frida-inject (attach). Returns process output. */
    public static String inject(String pkg, int pid, String remoteScript, Env e, int timeoutSec) {
        if (e.hasCli()) {
            String cmd = RootShell.quote(e.cliPath) + " -U -f " + RootShell.quote(pkg) + " -l " + RootShell.quote(remoteScript)
                    + " --no-pause -q 2>&1";
            return RootShell.exec(cmd, timeoutSec).out;
        }
        if (e.hasInject() && pid > 0) {
            String cmd = RootShell.quote(e.injectPath) + " -p " + pid + " -s "
                    + RootShell.quote(remoteScript) + " 2>&1";
            return RootShell.exec(cmd, timeoutSec).out;
        }
        return "";
    }

    public static String readAsset(DexEnv env, String name) {
        InputStream in = null;
        try {
            in = env.openAsset("scripts/" + name);
            byte[] b = new byte[in.available()];
            int off = 0, n;
            while (off < b.length && (n = in.read(b, off, b.length - off)) > 0) off += n;
            return new String(b, 0, off, "UTF-8");
        } catch (Throwable t) {
            return "";
        } finally {
            if (in != null) try { in.close(); } catch (Throwable ignored) {}
        }
    }
}
