package com.soreverse.mcp.dexforge;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;

/**
 * JVM smoke test for the Android-free core. Run with:
 *   java -cp <classes>:<test-classes> com.soreverse.mcp.dexforge.CoreSmokeTest
 * No device, no root, no Android framework needed.
 */
public final class CoreSmokeTest {

    private static int failures = 0;

    public static void main(String[] args) throws Exception {
        testMapsParsing();
        testCarve();
        testJobLifecycleWithoutRoot();
        testLogCursorAndProgress();
        testPruneOutputs();
        testInterruptAbortsShell();
        testPruneKeepsRunningOutput();
        testFreezeGuard();
        testPackageGuard();
        testCarveVersionsAndFlags();
        testSelectMergeCap();
        testStaleDumpFile();
        if (failures > 0) {
            System.out.println("FAIL: " + failures + " check(s)");
            System.exit(1);
        }
        System.out.println("ALL OK");
    }

    private static void check(String name, boolean cond) {
        System.out.println((cond ? "  ok   " : "  FAIL ") + name);
        if (!cond) failures++;
    }

    private static void testMapsParsing() {
        String maps = ""
                + "7a00000000-7a00040000 r-xp 00000000 fd:03 1234  /data/app/~~a==/com.foo-1==/base.apk\n"
                + "7b00000000-7b00400000 r--p 00000000 00:00 0     [anon:dalvik-classes.dex]\n"
                + "7c00000000-7c00040000 rw-p 00000000 00:00 0     \n";
        java.util.List<DumpEngine.Region> all = DumpEngine.parseMaps(maps);
        check("parseMaps reads 3 regions", all.size() == 3);
        check("region size computed", all.get(1).size() == 0x400000L);
        java.util.List<DumpEngine.Region> sel = DumpEngine.select(all, false, 512L * 1024 * 1024);
        check("select keeps the dalvik region, drops the apk", sel.size() == 1
                && sel.get(0).path.contains("dalvik"));
        java.util.List<DumpEngine.Region> deep = DumpEngine.select(all, true, 512L * 1024 * 1024);
        check("deep adds the anonymous rw region", deep.size() == 2);
    }

    /** Builds a minimal but structurally valid DEX image and carves it out of a raw blob. */
    private static void testCarve() throws Exception {
        File dir = new File(System.getProperty("java.io.tmpdir"), "dexforge-smoke");
        dir.mkdirs();
        File raw = new File(dir, "seg.bin");

        int fileSize = 512;
        byte[] dex = new byte[fileSize];
        byte[] magic = {'d', 'e', 'x', '\n', '0', '3', '5', 0};
        System.arraycopy(magic, 0, dex, 0, 8);
        put32(dex, 32, fileSize);          // file_size
        put32(dex, 36, 112);               // header_size
        put32(dex, 40, 0x12345678);        // endian_tag
        put32(dex, 52, 112);               // map_off -> map_list right after the header
        put32(dex, 56, 1);                 // string_ids_size
        put32(dex, 64, 1);                 // type_ids_size
        put32(dex, 96, 2);                 // class_defs_size
        put32(dex, 100, 200);              // class_defs_off
        put32(dex, 112, 1);                // map_list size = 1 entry
        dex[116] = 0x06;                   // TYPE_CLASS_DEF_ITEM
        put32(dex, 120, 2);                // count
        put32(dex, 124, 200);              // offset

        FileOutputStream fos = new FileOutputStream(raw);
        fos.write(new byte[64]);           // junk before the dex
        fos.write(dex);
        fos.write(new byte[32]);           // trailing junk
        fos.close();

        DexCarver.Sink sink = new DexCarver.Sink(new File(dir, "out"));
        final StringBuilder log = new StringBuilder();
        DexCarver.carve(raw, "TEST", sink, new DexCarver.Log() {
            @Override public void line(String s) { log.append(s).append('\n'); }
        });

        check("carved exactly one dex", sink.items.size() == 1);
        if (sink.items.size() == 1) {
            DexCarver.Dex d = sink.items.get(0);
            check("dex size matches header", d.size == fileSize);
            check("class count recovered", d.classes == 2);
            check("file written", d.file != null && d.file.exists() && d.file.length() == fileSize);
            byte[] out = new byte[fileSize];
            RandomAccessFile raf = new RandomAccessFile(d.file, "r");
            raf.readFully(out);
            raf.close();
            check("SHA-1 written back", !isZero(out, 12, 20));
            check("Adler32 written back", !isZero(out, 8, 4));
            // re-carving the same blob into the same sink must dedupe by sha256
            DexCarver.carve(raw, "TEST", sink, new DexCarver.Log() {
                @Override public void line(String s) { }
            });
            check("duplicate image deduped within one run", sink.items.size() == 1);
        }
    }

    /** No root on a dev box: the pipeline must fail cleanly, not hang or throw. */
    private static void testJobLifecycleWithoutRoot() throws Exception {
        File dir = new File(System.getProperty("java.io.tmpdir"), "dexforge-smoke-env");
        dir.mkdirs();
        DexEnv env = new DexEnv() {
            @Override public File filesDir() { return dir; }

            @Override public File cacheDir() { return dir; }

            @Override public java.io.InputStream openAsset(String name) {
                return new java.io.ByteArrayInputStream(new byte[0]);
            }
        };
        DexJobManager.Job job = DexJobManager.submit(
                env, new DexTarget("com.example.app", "Example"), EngineType.APK, new DexConfig());
        check("submit returns a job id", job.id.startsWith("unpack-"));
        long deadline = System.currentTimeMillis() + 90_000L;
        while (job.active() && System.currentTimeMillis() < deadline) Thread.sleep(200);
        check("job reached a terminal state", !job.active());
        check("state is done or failed", "done".equals(job.state) || "failed".equals(job.state));
        check("log captured", job.lineCount() > 0);
        check("result attached", job.result != null);
        check("second submit while running is refused", refusesSecondSubmit(env));
    }

    /** Incremental log reads must be stable across the ring buffer, and progress must stick. */
    private static void testLogCursorAndProgress() {
        DexJobManager.Job job = new DexJobManager.Job("unpack-test", new DexTarget("com.x", "X"), EngineType.MAP);
        job.emit("INFO", "one");
        job.emit("WARN", "two");
        long afterTwo = job.logSeq();
        check("cursor counts emitted lines", afterTwo == 2);
        check("linesFrom(0) returns everything", job.linesFrom(0).size() == 2);
        check("linesFrom(cursor) returns nothing new", job.linesFrom(afterTwo).isEmpty());
        job.emit("OK", "three");
        java.util.List<String> fresh = job.linesFrom(afterTwo);
        check("linesFrom(cursor) returns only the new line", fresh.size() == 1 && fresh.get(0).endsWith("three"));
        check("no gap reported for a live cursor", !job.logGap(afterTwo));
        job.stage("map-scan r1", 7, 21);
        check("progress stored", "map-scan r1".equals(job.stage) && job.stageCurrent == 7 && job.stageTotal == 21);
        check("gap reported for an impossible cursor", job.logGap(-5));
        check("tail(0) returns nothing", job.tail(0).isEmpty());
    }

    /** A cancelled job must return promptly and flag the abort instead of leaking the child. */
    private static void testInterruptAbortsShell() throws Exception {
        final Shell.Result[] holder = new Shell.Result[1];
        Thread t = new Thread(new Runnable() {
            @Override public void run() { holder[0] = Shell.sh("sleep 30", 60); }
        });
        long started = System.currentTimeMillis();
        t.start();
        Thread.sleep(400);
        t.interrupt();
        t.join(5000);
        long took = System.currentTimeMillis() - started;
        check("interrupted shell call returns", !t.isAlive());
        check("abort flagged", holder[0] != null && holder[0].aborted);
        check("aborted well before the 60s timeout", took < 5000);
    }

    /** keep=0 must still not delete the directory a running job is writing into. */
    private static void testPruneKeepsRunningOutput() throws Exception {
        File root = new File(System.getProperty("java.io.tmpdir"), "dexforge-prune-live");
        deleteTree(root);
        File live = new File(root, "com.example/20260101_010101");
        live.mkdirs();
        new File(live, "classes_01.dex").createNewFile();
        File old = new File(root, "com.example/20250101_010101");
        old.mkdirs();

        DexJobManager.Job job = new DexJobManager.Job("unpack-live", new DexTarget("com.example", "X"), EngineType.MAP);
        job.state = "running";
        job.outputDir(live.getAbsolutePath());
        DexJobManager.track(job);
        try {
            int removed = DexJobManager.pruneOutputs(root, 0);
            check("old dir pruned", removed == 1 && !old.exists());
            check("running job output survives keep=0", live.isDirectory()
                    && new File(live, "classes_01.dex").isFile());
        } finally {
            DexJobManager.untrack(job);
            deleteTree(root);
        }
    }

    private static void testPruneOutputs() throws Exception {
        File root = new File(System.getProperty("java.io.tmpdir"), "dexforge-prune");
        deleteTree(root);
        File pkgDir = new File(root, "com.example");
        for (String stamp : new String[]{"20260101_010101", "20260101_020202", "20260101_030303", "20260101_040404"}) {
            File d = new File(pkgDir, stamp);
            new File(d, "so").mkdirs();
            new File(d, "classes_01.dex").createNewFile();
            new File(d, "so/libjiagu.so").createNewFile();
        }
        int removed = DexJobManager.pruneOutputs(root, 2);
        check("prune removed the two oldest dirs", removed == 2);
        File[] left = pkgDir.listFiles();
        check("two dirs left", left != null && left.length == 2);
        check("newest kept", new File(pkgDir, "20260101_040404").isDirectory()
                && !new File(pkgDir, "20260101_010101").exists());
        check("prune deletes nested files too", !new File(pkgDir, "20260101_010101/so/libjiagu.so").exists());
        check("kept dir keeps its nested files", new File(pkgDir, "20260101_040404/so/libjiagu.so").isFile());
        deleteTree(root);
    }

    private static void deleteTree(File dir) {
        File[] kids = dir.listFiles();
        if (kids != null) for (File k : kids) { if (k.isDirectory()) deleteTree(k); else k.delete(); }
        dir.delete();
    }

    private static boolean refusesSecondSubmit(DexEnv env) {
        DexJobManager.Job job = DexJobManager.submit(
                env, new DexTarget("com.example.app", "Example"), EngineType.MAP, new DexConfig());
        try {
            DexJobManager.submit(env, new DexTarget("com.example.other", "Other"), EngineType.MAP, new DexConfig());
            return false;
        } catch (IllegalStateException expected) {
            return true;
        } finally {
            DexJobManager.cancel(job.id);
        }
    }

    private static boolean isZero(byte[] b, int off, int len) {
        for (int i = off; i < off + len; i++) if (b[i] != 0) return false;
        return true;
    }

    private static void put32(byte[] b, int off, int v) {
        b[off] = (byte) (v & 0xff);
        b[off + 1] = (byte) ((v >> 8) & 0xff);
        b[off + 2] = (byte) ((v >> 16) & 0xff);
        b[off + 3] = (byte) ((v >> 24) & 0xff);
    }

    /** A crashed run must not leave the target frozen forever: the freeze window is on disk. */
    private static void testFreezeGuard() {
        File dir = new File(System.getProperty("java.io.tmpdir"), "dexforge-smoke-guard");
        dir.mkdirs();
        DexEnv env = new DexEnv() {
            @Override public File filesDir() { return dir; }

            @Override public File cacheDir() { return dir; }

            @Override public java.io.InputStream openAsset(String name) {
                return new java.io.ByteArrayInputStream(new byte[0]);
            }
        };
        new File(dir, "frozen_pids").delete();
        FreezeGuard.mark(env, 4242);
        FreezeGuard.mark(env, 4243);
        FreezeGuard.mark(env, 4242);
        check("guard records each frozen pid once", FreezeGuard.read(env).size() == 2);
        FreezeGuard.clear(env, 4242);
        check("guard clears a thawed pid", FreezeGuard.read(env).size() == 1
                && FreezeGuard.read(env).contains(4243));
        int resumed = FreezeGuard.resumeAll(env);
        if (RootShell.isRoot()) {
            check("guard resumes and forgets with root", resumed == 1 && FreezeGuard.read(env).isEmpty());
        } else {
            check("guard keeps the record without root", resumed == 0 && FreezeGuard.read(env).size() == 1);
        }
        FreezeGuard.clear(env, 4243);
        check("guard ends empty", FreezeGuard.read(env).isEmpty());
    }

    /** Nothing that could reach a `su -c` line may pass as a package name. */
    private static void testPackageGuard() {
        check("plain package accepted", DexText.isPackage("com.example.app"));
        check("underscore and digits accepted", DexText.isPackage("com.a_b.c2"));
        check("shell metacharacters rejected", !DexText.isPackage("com.x; rm -rf /sdcard"));
        check("backtick rejected", !DexText.isPackage("com.x`id`"));
        check("dollar rejected", !DexText.isPackage("com.$(id).app"));
        check("space rejected", !DexText.isPackage("com.x y"));
        check("quote rejected", !DexText.isPackage("com.x'"));
        check("empty rejected", !DexText.isPackage(""));
        check("null rejected", !DexText.isPackage(null));
        check("leading dot rejected", !DexText.isPackage(".com.x"));
        check("double dot rejected", !DexText.isPackage("com..x"));
        check("trailing dot rejected", !DexText.isPackage("com.x."));
        check("quote escapes single quotes", "'a'\\''b'".equals(RootShell.quote("a'b")));
        check("injected package yields no pids", ProcessUtil.pids("com.x; id").isEmpty());
        check("injected package yields no apk path", Shell.pmPath("com.x; id").length() == 0);
        check("injected package yields no launcher", Shell.launcherComponent("com.x; id").length() == 0);

        // the pipeline itself must refuse before touching the shell
        File dir = new File(System.getProperty("java.io.tmpdir"), "dexforge-smoke-guard2");
        dir.mkdirs();
        DexEnv env = new DexEnv() {
            @Override public File filesDir() { return dir; }

            @Override public File cacheDir() { return dir; }

            @Override public java.io.InputStream openAsset(String name) {
                return new java.io.ByteArrayInputStream(new byte[0]);
            }
        };
        final StringBuilder log = new StringBuilder();
        DexLog sink = new DexLog() {
            @Override public void emit(String level, String message) {
                log.append(level).append(' ').append(message).append('\n');
            }
        };
        DexRunner.Result r = DexRunner.execute(env, new DexTarget("com.x; id", "evil"),
                EngineType.APK, new DexConfig(), sink, DexCancel.NEVER);
        check("pipeline refuses an injected package", "非法包名".equals(r.error));
        check("pipeline logs the refusal", log.toString().contains("非法包名"));
    }

    /** dex 040/041 must be found, and the repaired flags must tell the truth. */
    private static void testCarveVersionsAndFlags() throws Exception {
        File dir = new File(System.getProperty("java.io.tmpdir"), "dexforge-smoke-ver");
        dir.mkdirs();

        // clean header, version 040
        byte[] dex = dexImage(512, "040", false);
        File raw = new File(dir, "v040.bin");
        FileOutputStream fos = new FileOutputStream(raw);
        fos.write(dex);
        fos.close();
        DexCarver.Sink sink = new DexCarver.Sink(new File(dir, "out040"));
        DexCarver.carve(raw, "V040", sink, new DexCarver.Log() {
            @Override public void line(String s) { }
        });
        check("dex 040 carved", sink.items.size() == 1);
        if (sink.items.size() == 1) {
            DexCarver.Dex d = sink.items.get(0);
            check("clean header is not flagged repaired", !d.repaired && d.headerOk);
            check("version parsed", d.version == 40);
        }

        // zeroed file_size -> rebuilt from map_list, must be flagged
        byte[] broken = dexImage(512, "035", true);
        File raw2 = new File(dir, "broken.bin");
        fos = new FileOutputStream(raw2);
        fos.write(broken);
        fos.close();
        DexCarver.Sink sink2 = new DexCarver.Sink(new File(dir, "outBroken"));
        DexCarver.carve(raw2, "BROKEN", sink2, new DexCarver.Log() {
            @Override public void line(String s) { }
        });
        check("salvaged dex carved", sink2.items.size() == 1);
        if (sink2.items.size() == 1) {
            DexCarver.Dex d = sink2.items.get(0);
            check("salvaged dex is flagged repaired", d.repaired && !d.headerOk);
            check("salvaged dex keeps a note", d.note.length() > 0);
        }
    }

    private static byte[] dexImage(int fileSize, String version, boolean zeroFileSize) {
        byte[] dex = new byte[fileSize];
        byte[] magic = {'d', 'e', 'x', '\n',
                (byte) version.charAt(0), (byte) version.charAt(1), (byte) version.charAt(2), 0};
        System.arraycopy(magic, 0, dex, 0, 8);
        put32(dex, 32, zeroFileSize ? 0 : fileSize);
        put32(dex, 36, 112);
        put32(dex, 40, 0x12345678);
        put32(dex, 52, 112);
        put32(dex, 56, 1);
        put32(dex, 64, 1);
        put32(dex, 96, 2);
        put32(dex, 100, 200);
        put32(dex, 112, 1);
        dex[116] = 0x06;
        put32(dex, 120, 2);
        put32(dex, 124, 200);
        return dex;
    }

    /** Adjacent regions must not be merged past the 160 MB per-region ceiling. */
    private static void testSelectMergeCap() {
        DumpEngine.Region a = new DumpEngine.Region();
        a.start = 0x10000000L;
        a.end = a.start + 100L * 1024 * 1024;
        a.perms = "r--p";
        a.path = "[anon:dalvik-classes.dex]";
        DumpEngine.Region b = new DumpEngine.Region();
        b.start = a.end;
        b.end = b.start + 100L * 1024 * 1024;
        b.perms = "r--p";
        b.path = a.path;
        java.util.List<DumpEngine.Region> sel =
                DumpEngine.select(java.util.Arrays.asList(a, b), false, 1024L * 1024 * 1024);
        check("oversized merge refused", sel.size() == 2);

        DumpEngine.Region c = new DumpEngine.Region();
        c.start = 0x20000000L;
        c.end = c.start + 8L * 1024 * 1024;
        c.perms = "r--p";
        c.path = "[anon:dalvik-classes.dex]";
        DumpEngine.Region d = new DumpEngine.Region();
        d.start = c.end;
        d.end = d.start + 8L * 1024 * 1024;
        d.perms = "r--p";
        d.path = c.path;
        java.util.List<DumpEngine.Region> merged =
                DumpEngine.select(java.util.Arrays.asList(c, d), false, 1024L * 1024 * 1024);
        check("small neighbours still merge", merged.size() == 1
                && merged.get(0).size() == 16L * 1024 * 1024);
    }

    /** A segment left behind by a killed run must never be carved as fresh data. */
    private static void testStaleDumpFile() throws Exception {
        File dir = new File(System.getProperty("java.io.tmpdir"), "dexforge-smoke-stale");
        dir.mkdirs();
        File out = new File(dir, "seg.bin");
        FileOutputStream fos = new FileOutputStream(out);
        fos.write(new byte[8192]);
        fos.close();
        DumpEngine.Region r = new DumpEngine.Region();
        r.start = 0x40000000L;
        r.end = r.start + 8192;
        r.perms = "r--p";
        r.path = "";
        // pid 999999 does not exist: dd fails at once instead of mirroring a live process
        boolean ok = DumpEngine.dumpRegion(999999, r, out);
        check("stale segment removed before dumping", !out.exists() || out.length() == 0);
        check("failed dump reports failure", !ok);
    }
}
