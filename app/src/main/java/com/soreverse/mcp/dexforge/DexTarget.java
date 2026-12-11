package com.soreverse.mcp.dexforge;

/** Target app. DEXFORGE's version also carried a Drawable icon; the MCP path does not need it. */
public final class DexTarget {

    public final String pkg;
    public final String label;

    public DexTarget(String pkg, String label) {
        this.pkg = pkg == null ? "" : pkg.trim();
        this.label = (label == null || label.trim().length() == 0) ? this.pkg : label.trim();
    }
}
