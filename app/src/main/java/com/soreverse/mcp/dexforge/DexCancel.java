package com.soreverse.mcp.dexforge;

/** Cooperative cancellation, checked inside every long loop of the unpack pipeline. */
public interface DexCancel {

    boolean cancelled();

    DexCancel NEVER = new DexCancel() {
        @Override public boolean cancelled() { return false; }
    };
}
