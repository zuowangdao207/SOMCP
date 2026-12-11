package com.soreverse.mcp.dexforge;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;

/**
 * Host bridge for the DEXFORGE core.
 *
 * The whole core is Android-free on purpose: it only needs a cache dir, a files dir and
 * a way to read bundled Frida scripts. That keeps it compilable (and unit-testable) on a
 * plain JVM and lets SOMCP hand it an Application-backed implementation.
 */
public interface DexEnv {

    /** App-private files dir. Unpack output defaults to {@code filesDir()/dexforge}. */
    File filesDir();

    /** App-private cache dir. Raw memory segments and temp copies live here. */
    File cacheDir();

    /** Opens a bundled asset, e.g. {@code dexforge/scripts/01_universal_dexdump.js}. */
    InputStream openAsset(String name) throws IOException;
}
