package com.soreverse.mcp.dexforge;

/** Run log sink. One instance per unpack job. */
public interface DexLog {

    /** level is one of RAW / INFO / OK / WARN / ERR. */
    void emit(String level, String message);

    default void raw(String s) { emit("RAW", s); }

    default void info(String s) { emit("INFO", s); }

    default void ok(String s) { emit("OK", s); }

    default void warn(String s) { emit("WARN", s); }

    default void err(String s) { emit("ERR", s); }
}
