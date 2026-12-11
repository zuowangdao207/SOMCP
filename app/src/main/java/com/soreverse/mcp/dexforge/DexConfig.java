package com.soreverse.mcp.dexforge;

/**
 * Unpack tuning knobs. Replaces DEXFORGE's SharedPreferences-backed {@code Prefs} so an
 * MCP call can pass every value as JSON arguments and nothing is persisted implicitly.
 */
public final class DexConfig {

    /** Export target. Empty = keep everything inside {@code filesDir()/dexforge}. */
    public String outDir = "";
    /** Multi-round freeze capture; better against anti-debug shells. */
    public boolean strongMode = true;
    public int captureRounds = 3;
    public int captureGapMs = 800;
    public int waitSeconds = 12;
    public int maxScanMb = 512;
    public boolean autoExport = true;
    public boolean keepTemp = false;
    /** Force a specific bundled Frida script (empty = pick by detected packer). */
    public String fridaScript = "";

    public DexConfig() {}

    public int safeRounds() { return Math.max(1, Math.min(6, captureRounds)); }

    public int safeGapMs() { return Math.max(200, Math.min(3000, captureGapMs)); }

    public int safeWaitSeconds() { return Math.max(3, Math.min(120, waitSeconds)); }

    public int safeMaxScanMb() { return Math.max(64, Math.min(4096, maxScanMb)); }
}
