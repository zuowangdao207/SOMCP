package com.soreverse.mcp.dexforge;

/**
 * Cancellation + progress in one handle, so the pipeline threads a single object through
 * every strategy instead of two.
 */
public interface DexControl extends DexCancel, DexProgress {

    /** Published as soon as the pipeline picks its output dir, so pruning can protect it. */
    default void outputDir(String path) { }

    DexControl NEVER = new DexControl() {
        @Override public boolean cancelled() { return false; }

        @Override public void stage(String name, long current, long total) { }
    };

    /** Wraps a plain {@link DexCancel} when the caller has no progress sink. */
    static DexControl of(final DexCancel cancel) {
        if (cancel instanceof DexControl) return (DexControl) cancel;
        if (cancel == null) return NEVER;
        return new DexControl() {
            @Override public boolean cancelled() { return cancel.cancelled(); }

            @Override public void stage(String name, long current, long total) { }
        };
    }
}
