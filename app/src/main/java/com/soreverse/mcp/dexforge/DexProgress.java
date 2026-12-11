package com.soreverse.mcp.dexforge;

/**
 * Structured progress for a running unpack job.
 *
 * Logs are for humans; this is what a console progress bar or an MCP client polls.
 * {@code current}/{@code total} are meaningful only within a stage and reset when the
 * stage changes.
 */
public interface DexProgress {

    void stage(String name, long current, long total);

    DexProgress NONE = new DexProgress() {
        @Override public void stage(String name, long current, long total) { }
    };
}
