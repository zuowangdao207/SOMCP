package com.soreverse.mcp.dexforge;

import java.io.File;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Async job registry for unpack runs.
 *
 * A full unpack takes 10s to several minutes, which is far beyond what a single MCP
 * {@code tools/call} should block on (and it would hold SOMCP's single heavy-tool permit the
 * whole time). So the MCP layer only ever submits / polls / cancels jobs here, and the actual
 * pipeline runs on a background thread.
 *
 * One job at a time: two concurrent runs would freeze and mirror the same target process.
 */
public final class DexJobManager {

    public static final class Job implements DexLog, DexControl {

        public final String id;
        public final String pkg;
        public final String label;
        public final String engineCode;

        /** queued | running | done | failed | cancelled */
        public volatile String state = "queued";
        public volatile String error = "";
        public volatile long queuedAt = System.currentTimeMillis();
        public volatile long startedAt;
        public volatile long finishedAt;
        public volatile DexRunner.Result result;

        /** Current pipeline stage and its progress, e.g. stage="map-scan r2", 37/214 segments. */
        public volatile String stage = "";
        public volatile long stageCurrent;
        public volatile long stageTotal;
        /** Output dir, published by the pipeline as soon as it is created. */
        public volatile String outDir = "";

        private volatile boolean cancel;
        private volatile Thread thread;
        private final List<String> lines = Collections.synchronizedList(new ArrayList<String>());
        /** Absolute sequence of lines.get(0); grows as the ring buffer drops old lines. */
        private long firstSeq;

        Job(String id, DexTarget t, EngineType type) {
            this.id = id;
            this.pkg = t.pkg;
            this.label = t.label;
            this.engineCode = type.code;
        }

        @Override public boolean cancelled() { return cancel; }

        @Override public void emit(String level, String message) {
            String stamp = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
            String line = stamp + "  " + level + "  " + message;
            // size() and firstSeq must move together, or a reader can compute a cursor that
            // skips or repeats a line.
            synchronized (lines) {
                lines.add(line);
                while (lines.size() > MAX_LINES) {
                    lines.remove(0);
                    firstSeq++;
                }
            }
        }

        @Override public void outputDir(String path) { outDir = path == null ? "" : path; }

        @Override public void stage(String name, long current, long total) {
            stage = name == null ? "" : name;
            stageCurrent = current;
            stageTotal = total;
        }

        public boolean active() { return "queued".equals(state) || "running".equals(state); }

        public long elapsedMs() {
            if (startedAt == 0) return 0;
            long end = finishedAt > 0 ? finishedAt : System.currentTimeMillis();
            return end - startedAt;
        }

        /** Newest {@code n} log lines, oldest first. */
        public List<String> tail(int n) {
            if (n <= 0) return new ArrayList<String>();
            synchronized (lines) {
                int from = Math.max(0, lines.size() - n);
                return new ArrayList<String>(lines.subList(from, lines.size()));
            }
        }

        /**
         * Incremental read: every line whose absolute sequence is &gt;= {@code fromSeq}.
         * Poll with {@code fromSeq = logSeq()} returned by the previous call to fetch only
         * what is new. If the ring buffer already dropped the requested position the whole
         * retained buffer is returned and {@link #logGap()} reports it.
         */
        public List<String> linesFrom(long fromSeq) {
            synchronized (lines) {
                int from = (int) Math.max(0L, Math.min(fromSeq - firstSeq, lines.size()));
                return new ArrayList<String>(lines.subList(from, lines.size()));
            }
        }

        /** Absolute sequence to pass to the next {@link #linesFrom(long)} call. */
        public long logSeq() {
            synchronized (lines) { return firstSeq + lines.size(); }
        }

        /** True when {@link #linesFrom(long)} had to start later than the caller asked. */
        public boolean logGap(long fromSeq) {
            synchronized (lines) { return fromSeq < firstSeq; }
        }

        public int lineCount() { return lines.size(); }

        void requestCancel() {
            cancel = true;
            Thread t = thread;
            if (t != null) t.interrupt();
        }
    }

    private static final int MAX_LINES = 4000;
    private static final int MAX_JOBS = 12;
    private static final Map<String, Job> JOBS = new ConcurrentHashMap<String, Job>();
    private static final AtomicInteger SEQ = new AtomicInteger(1);
    private static final Object SUBMIT_LOCK = new Object();

    private DexJobManager() {}

    /** @throws IllegalStateException when another job is still running. */
    public static Job submit(final DexEnv env, final DexTarget target, final EngineType type,
                             final DexConfig cfg) {
        final String id = "unpack-" + SEQ.getAndIncrement();
        final Job job = new Job(id, target, type);
        // Check and claim in one critical section: two MCP calls arriving together would
        // otherwise both pass the "is anything running" test and freeze the same process.
        synchronized (SUBMIT_LOCK) {
            Job running = active();
            if (running != null) {
                throw new IllegalStateException("BUSY: job " + running.id + " (" + running.pkg + ") is " + running.state);
            }
            JOBS.put(id, job);
        }
        prune();

        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                job.state = "running";
                job.startedAt = System.currentTimeMillis();
                try {
                    DexRunner.Result r = DexRunner.execute(env, target, type, cfg, job, job);
                    job.result = r;
                    if (r.cancelled) {
                        job.state = "cancelled";
                    } else if (r.error != null && r.error.length() > 0) {
                        job.state = "failed";
                        job.error = r.error;
                    } else {
                        job.state = "done";
                    }
                } catch (Throwable e) {
                    job.state = "failed";
                    job.error = String.valueOf(e);
                    job.emit("ERR", "任务异常: " + e);
                } finally {
                    job.finishedAt = System.currentTimeMillis();
                }
            }
        }, "dexforge-" + id);
        t.setDaemon(true);
        job.thread = t;
        t.start();
        return job;
    }

    public static Job get(String id) { return id == null ? null : JOBS.get(id); }

    /** Package-private registry hook, used by tests to model a running job. */
    static void track(Job job) { JOBS.put(job.id, job); }

    static void untrack(Job job) { JOBS.remove(job.id); }

    public static Job active() {
        for (Job j : JOBS.values()) if (j.active()) return j;
        return null;
    }

    /** Newest first. */
    public static List<Job> list() {
        List<Job> all = new ArrayList<Job>(JOBS.values());
        Collections.sort(all, new java.util.Comparator<Job>() {
            @Override public int compare(Job a, Job b) {
                return a.queuedAt == b.queuedAt ? 0 : (a.queuedAt > b.queuedAt ? -1 : 1);
            }
        });
        return all;
    }

    public static boolean cancel(String id) {
        Job j = get(id);
        if (j == null || !j.active()) return false;
        j.requestCancel();
        return true;
    }

    /**
     * Deletes old output directories under {@code root/<pkg>/<timestamp>/}, keeping the newest
     * {@code keep} per package. Returns how many directories were removed.
     */
    public static int pruneOutputs(File root, int keep) {
        if (root == null || !root.isDirectory()) return 0;
        File[] pkgs = root.listFiles();
        if (pkgs == null) return 0;
        java.util.Set<String> live = new HashSet<String>();
        for (Job j : JOBS.values()) {
            if (!j.active() || j.outDir.isEmpty()) continue;
            live.add(j.outDir);
        }
        int removed = 0;
        for (File pkgDir : pkgs) {
            if (!pkgDir.isDirectory()) continue;
            File[] stamps = pkgDir.listFiles();
            if (stamps == null) continue;
            List<File> dirs = new ArrayList<File>();
            for (File f : stamps) if (f.isDirectory()) dirs.add(f);
            Collections.sort(dirs, new java.util.Comparator<File>() {
                @Override public int compare(File a, File b) {
                    return a.getName().compareTo(b.getName());   // yyyyMMdd_HHmmss sorts lexicographically
                }
            });
            for (int i = 0; i < dirs.size() - Math.max(0, keep); i++) {
                File victim = dirs.get(i);
                if (live.contains(victim.getAbsolutePath())) continue;   // a running job writes here
                if (deleteTree(victim)) removed++;
            }
        }
        return removed;
    }

    /** Removes a finished job's output directory. Returns false for a running job or a missing dir. */
    public static boolean deleteOutput(Job job) {
        if (job == null || job.active()) return false;
        DexRunner.Result r = job.result;
        if (r == null || r.outDir == null || r.outDir.length() == 0) return false;
        File dir = new File(r.outDir);
        if (!dir.isDirectory()) return false;
        return deleteTree(dir);
    }

    private static boolean deleteTree(File dir) {
        File[] kids = dir.listFiles();
        if (kids != null) {
            for (File k : kids) {
                if (k.isDirectory()) deleteTree(k); else k.delete();
            }
        }
        return dir.delete();
    }

    /** Keep the newest MAX_JOBS finished jobs; never drop a running one. */
    private static void prune() {
        List<Job> all = list();
        if (all.size() <= MAX_JOBS) return;
        Map<String, Job> keep = new LinkedHashMap<String, Job>();
        int n = 0;
        for (Job j : all) {
            if (j.active() || n < MAX_JOBS) {
                keep.put(j.id, j);
                if (!j.active()) n++;
            }
        }
        JOBS.clear();
        JOBS.putAll(keep);
    }
}
